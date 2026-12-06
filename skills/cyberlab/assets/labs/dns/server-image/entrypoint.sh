#!/bin/sh
# BIND for the dns lab. In dns-fastflux mode the A set of www.flux.invalid is replaced every 2 s by the
# next 5 TEST-NET-3 addresses (local dynamic update, TTL 30): a fast-flux name's answers keep changing.
set -eu
cp /etc/bind/lab-zones/*.db /var/lib/bind/ && chown bind:bind /var/lib/bind/*.db
named -u bind -c /etc/bind/named.conf.lab -f &
tries=0
until dig +short +tries=1 +time=1 @127.0.0.1 ns1.corp.invalid. A >/dev/null 2>&1; do
  tries=$((tries + 1)); [ "$tries" -lt 30 ] || { echo "named did not start" >&2; exit 2; }; sleep 1
done
if [ "${MODE:-}" = dns-fastflux ]; then
  ( i=0
    while :; do
      i=$((i + 1)); upd="update delete www.flux.invalid A
"
      for k in 0 1 2 3 4; do upd="${upd}update add www.flux.invalid 30 A 203.0.113.$(( (i * 5 + k) % 200 + 20 ))
"; done
      printf '%ssend\n' "$upd" | nsupdate -l >/dev/null 2>&1 || echo "nsupdate failed" >&2
      sleep 2
    done ) &
fi
touch /tmp/ready
wait
