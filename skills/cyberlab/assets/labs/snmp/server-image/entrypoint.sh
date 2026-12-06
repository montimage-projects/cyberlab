#!/bin/sh
# net-snmp snmpd 5.9.4 in the foreground with only the lab config (-C -c). /tmp/ready (the healthcheck) appears once
# UDP 161 is bound (00A1 in /proc/net/udp).
set -u
/usr/sbin/snmpd -f -Lo -C -c /lab/snmpd.conf &
for i in $(seq 1 30); do
  if grep -q ':00A1 ' /proc/net/udp; then touch /tmp/ready; break; fi
  sleep 1
done
[ -f /tmp/ready ] || { echo "snmpd did not start" >&2; exit 2; }
wait
