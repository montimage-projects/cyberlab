#!/bin/sh
# Home NAT router for the benign-noise lab (tls-retry-reset-nat). POSIX sh (busybox ash).
#
#   router.sh [--dry-run]   install the NAT rules, print them, mark the service ready, then wait
#
# The home devices (home-1..home-5) sit on the internal "home" network with no route off it: Docker's
# internal bridges drop a frame addressed outside the bridge's subnet. So they address the server as
# SERVER_ALIAS, the router's own home-side address, and the router
#   DNATs   SERVER_ALIAS:SERVER_PORT/tcp  ->  VICTIM:SERVER_PORT
#   MASQUERADEs everything it forwards onto the lab network to its one lab-side address (WAN_ADDR),
# so every device's connection reaches the victim from WAN_ADDR, as from behind a home router.
# Every value comes from the environment (docker-compose.yml). A missing or malformed value, or
# net.ipv4.ip_forward != 1 (containers inherit it from Docker's host), exits non-zero before any rule
# is installed: the service never becomes healthy and the run fails instead of capturing nothing.
set -eu

die() { echo "router: $*" >&2; exit 2; }

need() { eval "v=\${$1:-}"; [ -n "$v" ] || die "$1 is not set"; printf '%s' "$v"; }

ipv4() { # NAME VALUE: fails unless VALUE is a dotted quad
  case "$2" in *[!0-9.]*|.*|*.|*..*|"") die "$1='$2' is not an IPv4 address";; esac
  old_ifs=$IFS; IFS=.; set -- $2; IFS=$old_ifs
  [ $# -eq 4 ] || die "'$*' is not an IPv4 address"
  for o in "$@"; do [ "$o" -le 255 ] || die "'$1.$2.$3.$4' is not an IPv4 address"; done
}

dry=0
[ "${1:-}" = "--dry-run" ] && dry=1

SERVER_ALIAS=$(need SERVER_ALIAS); ipv4 SERVER_ALIAS "$SERVER_ALIAS"
WAN_ADDR=$(need WAN_ADDR); ipv4 WAN_ADDR "$WAN_ADDR"
VICTIM=$(need VICTIM); ipv4 VICTIM "$VICTIM"
SERVER_PORT=$(need SERVER_PORT)
case "$SERVER_PORT" in ''|*[!0-9]*) die "SERVER_PORT=$SERVER_PORT is not an integer";; esac
[ "$SERVER_PORT" -ge 1 ] && [ "$SERVER_PORT" -le 65535 ] || die "SERVER_PORT=$SERVER_PORT is out of range"

if [ "$dry" = 1 ]; then
  home_if="<home-if>"; wan_if="<wan-if>"
else
  fwd=$(cat "${IP_FORWARD_FILE:-/proc/sys/net/ipv4/ip_forward}")
  [ "$fwd" = 1 ] || die "net.ipv4.ip_forward is $fwd, not 1: the router cannot forward"
  if_of() { ip -o -4 addr show | awk -v a="$1" '{split($4, p, "/"); if (p[1] == a) print $2}' | head -1; }
  home_if=$(if_of "$SERVER_ALIAS"); [ -n "$home_if" ] || die "no interface holds SERVER_ALIAS $SERVER_ALIAS"
  wan_if=$(if_of "$WAN_ADDR"); [ -n "$wan_if" ] || die "no interface holds WAN_ADDR $WAN_ADDR"
fi

run() { if [ "$dry" = 1 ]; then echo "$*"; else "$@"; fi; }
run iptables -t nat -A PREROUTING -i "$home_if" -d "$SERVER_ALIAS" -p tcp --dport "$SERVER_PORT" -j DNAT --to-destination "$VICTIM:$SERVER_PORT"
run iptables -t nat -A POSTROUTING -o "$wan_if" -j MASQUERADE
[ "$dry" = 1 ] && exit 0
iptables -t nat -S
touch /tmp/nat-ready
echo "router: DNAT $SERVER_ALIAS:$SERVER_PORT -> $VICTIM:$SERVER_PORT, MASQUERADE to $WAN_ADDR"
exec sleep 2147483647
