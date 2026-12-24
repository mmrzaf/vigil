#!/bin/sh
# Run vigil as the owner of the range, with a home of its own.
#
#   laptop.sh fresh       forget everything and set up anew
#   laptop.sh node        run the laptop's node in the background
#   laptop.sh stop        stop it
#   laptop.sh vigil …     any vigil command
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
lab=${VIGIL_LAB:-$HOME/.cache/vigil-lab}
home=${VIGIL_RUN:-$lab/run}/laptop
export XDG_CONFIG_HOME="$home/config" XDG_DATA_HOME="$home/data"

stop() {
    if [ -e "$home/node.pid" ]; then
        kill "$(cat "$home/node.pid")" 2>/dev/null || true
        rm -f "$home/node.pid"
    fi
}

case ${1:-} in
fresh)
    stop
    rm -rf "$home"
    mkdir -p "$home"
    cat >"$home/ssh_config" <<END
Host web-1
    Port ${VIGIL_VM_PORT:-22722}
Host db-1
    Port ${VIGIL_SECOND_PORT:-22723}
Host *
    HostName 127.0.0.1
    User deploy
    IdentityFile $lab/key
    IdentitiesOnly yes
    StrictHostKeyChecking no
    UserKnownHostsFile /dev/null
    LogLevel ERROR
END
    "$here/bin/vigil" init >/dev/null
    printf 'ssh_config = "%s"\nzone = "UTC"\n' "$home/ssh_config" >>"$XDG_CONFIG_HOME/vigil/vigil.toml"
    ;;
node)
    stop
    "$here/bin/vigil" node >>"$home/node.log" 2>&1 &
    echo $! >"$home/node.pid"
    ;;
stop) stop ;;
vigil)
    shift
    exec "$here/bin/vigil" "$@"
    ;;
*)
    sed -n '2,8p' "$0" >&2
    exit 2
    ;;
esac
