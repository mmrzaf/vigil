#!/bin/sh
# Runs in the machine: a pipeline worker in a container, which deploys by
# talking to Docker, the way a self-hosted build server does.
set -eu
jobs=/srv/apps/jobs
job() {
    echo "$1" >"$jobs/new" && mv "$jobs/new" "$jobs/next.sh"
    for _ in $(seq 60); do
        [ -e "$jobs/next.sh" ] || return 0
        sleep 0.5
    done
    echo "the pipeline did not do its job" >&2
    return 1
}

case $1 in
start)
    mkdir -p "$jobs"
    # The worker looks for jobs by itself. Nobody runs anything in it from
    # outside.
    docker run -d --name pipeline --restart unless-stopped \
        -e PATH=/usr/sbin:/usr/bin:/bin -v /var/run/docker.sock:/var/run/docker.sock \
        -v /usr:/usr:ro -v /lib64:/lib64:ro -v /lib:/lib:ro -v /srv/apps:/srv/apps -v /root:/root:ro shop:1 \
        /bin/sh -c 'while true; do if [ -e /srv/apps/jobs/next.sh ]; then sh /srv/apps/jobs/next.sh; rm -f /srv/apps/jobs/next.sh; fi; sleep 0.5; done' >/dev/null
    ;;
work)
    # It has deployed before.
    job "/root/shop.sh 1"
    ;;
deploy)
    job "/root/shop.sh 3"
    ;;
esac
