#!/bin/sh
# A disposable Debian 13 machine for the attack range. No root is needed.
#
#   vm.sh prepare        make the image every run starts from (once)
#   vm.sh start          boot a fresh machine from it
#   vm.sh ssh [command]  run something there as root
#   vm.sh as USER [cmd]  the same as another account
#   vm.sh push FILE TO   copy a file there
#   vm.sh stop           throw the machine away
set -eu

lab=${VIGIL_LAB:-$HOME/.cache/vigil-lab}
port=${VIGIL_VM_PORT:-22722}
memory=${VIGIL_VM_MEMORY:-1024}
run=${VIGIL_RUN:-$lab/run}
image=$lab/debian-13-generic-amd64.qcow2
ready=$lab/ready.qcow2
key=$lab/key

[ -r "$lab/env.sh" ] || { echo "run make tools first" >&2; exit 1; }
# shellcheck source=/dev/null
. "$lab/env.sh"
mkdir -p "$run"

# The tools' own library path would confuse the system's ssh.
remote() {
    account=$1
    shift
    env -u LD_LIBRARY_PATH ssh -q -p "$port" -i "$key" -o IdentitiesOnly=yes -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR "$account@127.0.0.1" "$@"
}

free_memory() { awk '/MemAvailable/ {print int($2 / 1024)}' /proc/meminfo; }

boot() {
    disk=$1
    if [ -e "$run/pid" ] && kill -0 "$(cat "$run/pid")" 2>/dev/null; then
        echo "a machine is running already; vm.sh stop" >&2
        exit 1
    fi
    if [ "$(free_memory)" -lt $((memory + 1024)) ]; then
        echo "only $(free_memory) MB of memory are free; the machine needs $memory MB and some room beside it" >&2
        exit 1
    fi
    qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m "$memory" -display none \
        -L "$LAB_TOOLS/usr/share/seabios" -L "$LAB_TOOLS/usr/share/qemu" \
        -drive "file=$disk,if=virtio,discard=unmap" -drive "file=$lab/seed.iso,if=virtio,format=raw,readonly=on" \
        -netdev "user,id=net,hostfwd=tcp:127.0.0.1:$port-:22" -device virtio-net-pci,netdev=net,romfile= \
        -device virtio-rng-pci -serial "file:$run/console.log" -daemonize -pidfile "$run/pid"
    tries=0
    until remote root true 2>/dev/null; do
        tries=$((tries + 1))
        if [ "$tries" -gt 90 ]; then
            echo "the machine does not answer; see $run/console.log" >&2
            exit 1
        fi
        sleep 1
    done
}

seed() {
    [ -e "$key" ] || env -u LD_LIBRARY_PATH ssh-keygen -q -t ed25519 -N '' -C range -f "$key"
    cat >"$lab/user-data" <<END
#cloud-config
hostname: web-1
disable_root: false
ssh_pwauth: false
users:
  - name: root
    ssh_authorized_keys: ["$(cat "$key.pub")"]
  - name: deploy
    shell: /bin/bash
    groups: [sudo]
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    ssh_authorized_keys: ["$(cat "$key.pub")"]
END
    printf 'instance-id: range\n' >"$lab/meta-data"
    cloud-localds "$lab/seed.iso" "$lab/user-data" "$lab/meta-data"
}

stop() {
    if [ -e "$run/pid" ]; then
        kill "$(cat "$run/pid")" 2>/dev/null || true
        while kill -0 "$(cat "$run/pid" 2>/dev/null)" 2>/dev/null; do sleep 0.2; done
        rm -f "$run/pid"
    fi
    rm -f "$run/disk.qcow2"
}

case ${1:-} in
prepare)
    stop
    seed
    rm -f "$ready"
    qemu-img create -q -f qcow2 -F qcow2 -b "$image" "$ready" 8G
    boot "$ready"
    # A machine behind a proxy reaches it at the address of the host.
    proxy=${HTTPS_PROXY:-${https_proxy:-}}
    proxy=$(printf '%s' "$proxy" | sed -E 's#//(127\.0\.0\.1|localhost)#//10.0.2.2#')
    remote root sh -eu <<END
if [ -n "$proxy" ]; then printf 'Acquire::http::Proxy "$proxy";\nAcquire::https::Proxy "$proxy";\n' >/etc/apt/apt.conf.d/01proxy; fi
cloud-init status --wait >/dev/null || true
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -qq -y --no-install-recommends docker.io docker-cli docker-compose cron at logrotate busybox-static netcat-openbsd socat gcc libc6-dev >/dev/null
systemctl disable --now apt-daily.timer apt-daily-upgrade.timer
touch /etc/cloud/cloud-init.disabled
apt-get clean
sync
END
    remote root systemctl poweroff || true
    while kill -0 "$(cat "$run/pid")" 2>/dev/null; do sleep 0.5; done
    rm -f "$run/pid"
    echo "ready"
    ;;
start)
    [ -e "$ready" ] || { echo "run vm.sh prepare first" >&2; exit 1; }
    stop
    qemu-img create -q -f qcow2 -F qcow2 -b "$ready" "$run/disk.qcow2"
    boot "$run/disk.qcow2"
    ;;
ssh)
    shift
    remote root "$@"
    ;;
as)
    account=$2
    shift 2
    remote "$account" "$@"
    ;;
push)
    remote root "cat >'$3.new' && chmod 755 '$3.new' && mv '$3.new' '$3'" <"$2"
    ;;
stop) stop ;;
*)
    sed -n '2,11p' "$0" >&2
    exit 2
    ;;
esac
