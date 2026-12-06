#!/bin/sh
# private-alias.sh: the private-to-outside addressing of a lab (mission option "addressing:
# private-to-outside", issue #80; the batch-2 forced-auth wan-* technique). cyberlab's policy pins only
# TEST-NET subnets, so a lab cannot put an RFC 1918 address in docker-compose.yml. A client service adds
# one at run time as a /32 alias on its lab interface, with an on-link /32 route to each outside peer
# that uses the alias as source; the outside server adds an on-link /32 route back to the alias. The
# packets then go RFC 1918 -> TEST-NET ("private -> outside"), so HOME_NET/EXTERNAL_NET rules apply.
# Needs cap_add: [NET_ADMIN] and iproute2 in the service's image. Works on a Docker host without
# br_netfilter filtering of the bridge (checked on the DGX for batch 2); a host that filters off-subnet
# frames on the bridge drops the session, which the trace's expectations then show.
#
# Usage:
#   private-alias.sh alias <rfc1918-ip> <peer-ip>... [-- command...]   the client: alias + routes to peers
#   private-alias.sh route <rfc1918-ip>... [-- command...]              the server: on-link routes back
#   --dry-run first prints the ip commands instead of running them. DEV (default eth0) is the interface.
# A bad address fails closed (exit 2) before any change.
set -eu
dry=0; [ "${1:-}" = --dry-run ] && { dry=1; shift; }
dev="${DEV:-eth0}"
fail() { echo "private-alias: $1" >&2; exit 2; }
valid_ip() { # <ip>: a dotted-quad IPv4 address
  case "$1" in *[!0-9.]*|"") return 1;; esac
  echo "$1" | awk -F. '{ ok = (NF == 4); for (i = 1; i <= NF; i++) if ($i == "" || $i + 0 > 255) ok = 0 } END { exit !ok }'
}
private() { # <ip>: RFC 1918
  valid_ip "$1" || return 1
  set -- $(echo "$1" | tr . ' ')
  [ "$1" = 10 ] || { [ "$1" = 172 ] && [ "$2" -ge 16 ] && [ "$2" -le 31 ]; } || { [ "$1" = 192 ] && [ "$2" = 168 ]; }
}
testnet() { # <ip>: RFC 5737 (the fake-WAN ranges cyberlab allows)
  valid_ip "$1" || return 1
  set -- $(echo "$1" | tr . ' ')
  [ "$1.$2.$3" = 192.0.2 ] || [ "$1.$2.$3" = 198.51.100 ] || [ "$1.$2.$3" = 203.0.113 ]
}
run() { if [ "$dry" = 1 ]; then echo "$*"; else "$@"; fi; }
role="${1:-}"; [ $# -gt 0 ] && shift
case "$role" in
  alias)
    me="${1:-}"; [ -n "$me" ] || fail "alias needs an RFC 1918 address"; shift
    private "$me" || fail "alias $me is not an RFC 1918 address (10/8, 172.16/12, 192.168/16)"
    peers=""
    while [ $# -gt 0 ] && [ "$1" != -- ]; do
      testnet "$1" || private "$1" || fail "peer $1 is neither a TEST-NET nor an RFC 1918 lab address"
      peers="$peers $1"; shift
    done
    [ -n "$peers" ] || fail "alias needs at least one peer"
    run ip addr add "$me/32" dev "$dev"
    for p in $peers; do run ip route add "$p/32" dev "$dev" src "$me"; done ;;
  route)
    routes=""
    while [ $# -gt 0 ] && [ "$1" != -- ]; do
      private "$1" || fail "route $1 is not an RFC 1918 address"
      routes="$routes $1"; shift
    done
    [ -n "$routes" ] || fail "route needs at least one RFC 1918 address"
    for r in $routes; do run ip route add "$r/32" dev "$dev"; done ;;
  *) fail "usage: private-alias.sh [--dry-run] alias <rfc1918-ip> <peer>... | route <rfc1918-ip>... [-- command...]" ;;
esac
[ "${1:-}" = -- ] && shift
[ $# -gt 0 ] && exec "$@"
exit 0
