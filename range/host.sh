#!/bin/sh
# Runs in the machine: the parts of an ordinary server that the range needs.
# $1 is the intruder's public key and $2 a robot's.
set -eu

# A key that somebody added and the owner never approved.
echo "$1" >>/root/.ssh/authorized_keys

# Only listed accounts may log in, as on a server that somebody looks after.
echo 'AllowUsers root deploy tunnel' >/etc/ssh/sshd_config.d/10-listed.conf
systemctl reload ssh

# An account that can do one thing.
useradd --system --create-home --shell /bin/sh tunnel
install -d -o tunnel -g tunnel -m 700 /home/tunnel/.ssh
echo "restrict,command=\"/usr/local/bin/wake\" $2" >/home/tunnel/.ssh/authorized_keys
chown tunnel: /home/tunnel/.ssh/authorized_keys
install -d -o tunnel /run/wake
echo 'd /run/wake 0755 tunnel tunnel -' >/etc/tmpfiles.d/wake.conf
cat >/usr/local/bin/wake <<'END'
#!/bin/sh
date +%s >/run/wake/wake && echo awake
END

# A service on the host that runs as root and has a hole. It uses a shell every
# day, so a shell in it is nothing special.
cp /root/victim /usr/local/bin/panel
cat >/etc/systemd/system/panel.service <<'END'
[Service]
ExecStart=/usr/local/bin/panel 127.0.0.1:8081
Restart=always
[Install]
WantedBy=multi-user.target
END

# A job that renews a certificate and tells a server.
cat >/usr/local/bin/renew <<'END'
#!/bin/sh
set -e
mkdir -p /etc/ssl/site
date >/etc/ssl/site/cert.pem.new
mv /etc/ssl/site/cert.pem.new /etc/ssl/site/cert.pem
systemctl reload-or-restart panel.service
END
cat >/etc/systemd/system/renew.service <<'END'
[Service]
Type=oneshot
ExecStart=/usr/local/bin/renew
END

# A backup that asks Docker, run by cron as root.
cat >/usr/local/bin/backup <<'END'
#!/bin/sh
mkdir -p /srv/backup
docker exec shop-web-1 cat /etc/version >/srv/backup/version
tar -C /srv/apps -cf /srv/backup/shop.tar shop
END
# Every minute, so that the range need not wait for a night.
echo '* * * * * root /usr/local/bin/backup' >/etc/cron.d/backup

# A job outside the usual places.
mkdir -p /srv/jobs
printf '#!/bin/sh\ndate >/srv/jobs/last\n' >/srv/jobs/nightly
chmod 755 /srv/jobs/nightly
cat >/etc/systemd/system/nightly.service <<'END'
[Service]
Type=oneshot
ExecStart=/srv/jobs/nightly
END
chmod 755 /usr/local/bin/wake /usr/local/bin/renew /usr/local/bin/backup
systemctl daemon-reload
systemctl enable --now --quiet panel.service cron.service

# An image somebody prepared.
root=$(mktemp -d)
echo evil >"$root/evil"
tar -C "$root" -c . | docker import --change 'CMD ["/bin/sleep","60"]' - evil:1 >/dev/null
rm -r "$root"
