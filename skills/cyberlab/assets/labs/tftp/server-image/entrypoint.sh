#!/bin/sh
# tftpd-hpa 5.2 on UDP 69, chrooted to /srv/tftp (--secure), accepting writes (--create; an existing file must be
# world-writable). /tmp/ready (the healthcheck) appears once UDP 69 is bound (0045 in /proc/net/udp).
set -u
/usr/sbin/in.tftpd --foreground --listen --address 0.0.0.0:69 --secure --create --user tftp /srv/tftp &
for i in $(seq 1 30); do
  if grep -q ':0045 ' /proc/net/udp; then touch /tmp/ready; break; fi
  sleep 1
done
[ -f /tmp/ready ] || { echo "tftpd did not start" >&2; exit 2; }
wait
