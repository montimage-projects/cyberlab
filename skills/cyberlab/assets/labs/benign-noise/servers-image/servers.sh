#!/bin/sh
# Real servers for the benign-noise real-tool modes, in the victim's network namespace (same address):
#   dns-cdn   BIND 9 answers cdn.invalid; every CDN_TTL seconds each name's A RRset is replaced by the next
#             CDN_RECORDS addresses of its pool of 2 x CDN_RECORDS (nsupdate -l), the way a load balancer's
#             DNS hands out a changing subset of its addresses (mechanism.md, dns-cdn.pcap)
#   rdp-tls   xrdp with security_layer=tls, TLS 1.2, the build-time certificate without subjectAltName
#   tls-nosni nginx appliance UI on TLS 1.2 :8443, certificate without subjectAltName
# A bad knob fails closed before any server starts. --plan prints the dns-cdn rotation and exits.
set -eu
fail() { echo "servers: FAILED: $1" >&2; exit 2; }
int_in() { # <name> <value> <low> <high>
  case "$2" in ''|*[!0-9]*) fail "$1='$2' is not an integer";; esac
  [ "$2" -ge "$3" ] && [ "$2" -le "$4" ] || fail "$1=$2 is out of range ($3..$4)"
}
NAMES="www.shop img.shop api.app"
ttl="${CDN_TTL:-60}"; n="${CDN_RECORDS:-8}"
int_in CDN_TTL "$ttl" 1 180
int_in CDN_RECORDS "$n" 1 16
pool=$((2 * n)); step=$(( n / 2 )); [ "$step" -ge 1 ] || step=1
update() { # <round>: the nsupdate script that installs round k's address window for every name
  k=$1; i=0
  for name in $NAMES; do
    i=$((i + 1)); base=$((i * 32))   # each name owns 203.0.113.<32i>..<32i+pool-1> (RFC 5737 TEST-NET-3)
    echo "update delete $name.cdn.invalid. A"
    j=0
    while [ "$j" -lt "$n" ]; do
      echo "update add $name.cdn.invalid. $ttl A 203.0.113.$((base + (k * step + j) % pool))"
      j=$((j + 1))
    done
  done
  echo "send"
}
mode="${1:-}"
if [ "$mode" = --plan ]; then update "${2:-0}"; exit 0; fi
case "$mode" in
  dns-cdn)
    cp /etc/bind/cdn.invalid.db /var/lib/bind/cdn.invalid.db && chown bind:bind /var/lib/bind/cdn.invalid.db
    named -u bind -c /etc/bind/named.conf.lab -f &
    tries=0
    until dig +short +tries=1 +time=1 @127.0.0.1 ns.cdn.invalid. A >/dev/null 2>&1; do
      tries=$((tries + 1)); [ "$tries" -lt 30 ] || fail "named did not answer within 30 s"; sleep 1
    done
    k=0
    while :; do
      update "$k" | nsupdate -l || fail "nsupdate refused round $k"
      [ "$k" -gt 0 ] || { touch /tmp/servers-ready; echo "servers: BIND answers cdn.invalid, $n A records per name, TTL $ttl s, pool $pool, rotating every $ttl s"; }
      sleep "$ttl"; k=$((k + 1))
    done ;;
  rdp-tls)
    mkdir -p /var/run/xrdp
    xrdp --nodaemon &
    sleep 2; touch /tmp/servers-ready; echo "servers: xrdp on 3389, security_layer=tls, TLS 1.2"
    wait ;;
  tls-nosni)
    nginx -c /etc/nginx/appliance.conf -g 'daemon off;' &
    sleep 1; touch /tmp/servers-ready; echo "servers: appliance UI on TLS 1.2 :8443"
    wait ;;
  *) fail "unknown mode '$mode' (dns-cdn, rdp-tls, tls-nosni)" ;;
esac
