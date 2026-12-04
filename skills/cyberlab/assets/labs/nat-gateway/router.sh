#!/bin/sh
# NAT gateway and inside-host addresses for the nat-gateway cyberlab lab. POSIX sh (busybox ash).
#
#   router.sh gateway [--dry-run]   (router service) install the NAT and filter rules for $MODE, print
#                                   them, mark the service ready and wait until the lab is torn down
#   router.sh hosts [--dry-run]     (inside-hosts sidecar, in the victim's network namespace) add the
#                                   INSIDE_HOSTS scan-target addresses to the victim's interface
#
# --dry-run prints the commands without running them (interfaces and the router's own addresses
# appear as <inside-if>, <outside-if>, <inside-addr>, <outside-addr>) and skips the ip_forward check.
#
# The address convention (trace_doc.py nat_summary records the same mapping in the provenance):
#   port-forward   <outside-addr>:FORWARD_PORT -> VICTIM:FORWARD_PORT
#   inside host k  INSIDE_HOST_FIRST+k, held by the victim; scan alias SCAN_ALIAS_FIRST+k on the router
#                  is DNATed to it (k = 0 .. INSIDE_HOSTS-1)
#   SNAT           MASQUERADE to <inside-addr>, or in ONE_TO_ONE_MODES the k-th address of SOURCES ->
#                  SNAT_POOL_FIRST+k (the router holds the pool addresses so the victim's ARP finds them)
#   filter         FORWARD policy DROP; only DNATed connections and their replies pass. No route is added.
#
# Every value comes from the environment (docker-compose.yml). A missing, unparsable or out-of-range
# value, an unknown MODE, or net.ipv4.ip_forward != 1 (read from IP_FORWARD_FILE, default
# /proc/sys/net/ipv4/ip_forward) exits non-zero before any rule is installed, so the service never
# becomes healthy and the run fails instead of capturing untranslated traffic.
set -eu

die() { echo "router: $*" >&2; exit 2; }

need() { # NAME: the variable's value; fails when it is unset or empty
  eval "v=\${$1:-}"
  [ -n "$v" ] || die "$1 is not set"
  printf '%s' "$v"
}

ip_int() { # dotted quad -> integer
  case "$1" in
    *[!0-9.]*|.*|*.|*..*|"") die "'$1' is not an IPv4 address";;
  esac
  old_ifs=$IFS; IFS=.; set -- $1; IFS=$old_ifs
  [ $# -eq 4 ] || die "'$*' is not an IPv4 address"
  for o in "$@"; do [ "$o" -le 255 ] || die "'$1.$2.$3.$4' is not an IPv4 address"; done
  echo $(( ($1 << 24) + ($2 << 16) + ($3 << 8) + $4 ))
}

int_ip() { echo "$(( ($1 >> 24) & 255 )).$(( ($1 >> 16) & 255 )).$(( ($1 >> 8) & 255 )).$(( $1 & 255 ))"; }

net_parse() { # NAME CIDR: sets <NAME>_base and <NAME>_last to the first and last address integers
  cidr=$2; addr=${cidr%/*}; bits=${cidr#*/}
  [ "$addr" != "$cidr" ] || die "$1=$cidr is not a network such as 198.51.100.64/27"
  case "$bits" in ''|*[!0-9]*) die "$1=$cidr has no prefix length";; esac
  [ "$bits" -ge 8 ] && [ "$bits" -le 30 ] || die "$1=$cidr prefix must be /8 to /30"
  n=$(ip_int "$addr")
  size=$(( 1 << (32 - bits) ))
  [ $(( n % size )) -eq 0 ] || die "$1=$cidr is not a network address"
  eval "$1_base=$n; $1_last=$(( n + size - 1 ))"
}

host_of() { # NET N WHAT: fails unless address integer N is a usable host of network NET
  eval "b=\$$1_base; l=\$$1_last"
  [ "$2" -gt "$b" ] && [ "$2" -lt "$l" ] || die "$3 $(int_ip "$2") is not a host address of $(int_ip "$b")/$(( 32 - $(bits_of "$b" "$l") ))"
}
bits_of() { s=$(( $2 - $1 + 1 )); k=0; while [ "$s" -gt 1 ]; do s=$(( s / 2 )); k=$(( k + 1 )); done; echo "$k"; }

int_knob() { # NAME VALUE LOW HIGH
  case "$2" in ''|*[!0-9]*) die "$1=$2 is not an integer";; esac
  [ "$2" -ge "$3" ] && [ "$2" -le "$4" ] || die "$1=$2 is out of range ($3-$4)"
}

in_list() { # WORD LIST
  for w in $2; do [ "$w" = "$1" ] && return 0; done
  return 1
}

load() { # validate every value both commands use; sets the globals below
  MODE=$(need MODE); MODES=$(need MODES); ONE_TO_ONE_MODES=${ONE_TO_ONE_MODES:-}
  in_list "$MODE" "$MODES" || die "unknown mode '$MODE' (modes: $MODES)"
  net_parse INSIDE "$(need INSIDE_NET)"
  net_parse OUTSIDE "$(need OUTSIDE_NET)"
  victim=$(ip_int "$(need VICTIM)"); host_of INSIDE "$victim" VICTIM
  port=$(need FORWARD_PORT); int_knob FORWARD_PORT "$port" 1 65535
  hosts=$(need INSIDE_HOSTS); int_knob INSIDE_HOSTS "$hosts" 1 254
  host_first=$(ip_int "$(need INSIDE_HOST_FIRST)")
  alias_first=$(ip_int "$(need SCAN_ALIAS_FIRST)")
  pool_first=$(ip_int "$(need SNAT_POOL_FIRST)")
  sources=$(need SOURCES)
  nsrc=0
  for s in $sources; do
    s_int=$(ip_int "$s"); host_of OUTSIDE "$s_int" "SOURCES address"
    nsrc=$(( nsrc + 1 ))
  done
  host_of INSIDE "$host_first" "INSIDE_HOST_FIRST"
  host_of INSIDE "$(( host_first + hosts - 1 ))" "INSIDE_HOSTS=$hosts: inside host"
  host_of OUTSIDE "$alias_first" "SCAN_ALIAS_FIRST"
  host_of OUTSIDE "$(( alias_first + hosts - 1 ))" "INSIDE_HOSTS=$hosts: scan alias"
  host_of INSIDE "$pool_first" "SNAT_POOL_FIRST"
  host_of INSIDE "$(( pool_first + nsrc - 1 ))" "SNAT pool for $nsrc SOURCES:"
  # the inside hosts sit between the victim and the SNAT pool: no address is held twice
  [ "$host_first" -gt "$victim" ] || die "INSIDE_HOST_FIRST must follow VICTIM"
  [ $(( host_first + hosts - 1 )) -lt "$pool_first" ] ||
    die "INSIDE_HOSTS=$hosts runs into the SNAT pool at $(int_ip "$pool_first") (at most $(( pool_first - host_first )))"
}

DRY=0
run() { if [ "$DRY" = 1 ]; then echo "$*"; else "$@"; fi; }

iface_in() { # NET: '<interface> <address>' of the interface holding an address of network NET
  eval "b=\$$1_base; l=\$$1_last"
  ip -o -4 addr show | awk '{split($4, a, "/"); print $2, a[1]}' | while read -r ifc a; do
    n=$(ip_int "$a")
    if [ "$n" -gt "$b" ] && [ "$n" -lt "$l" ]; then echo "$ifc $a"; break; fi
  done
}

check_forwarding() {
  f=${IP_FORWARD_FILE:-/proc/sys/net/ipv4/ip_forward}
  v=$(cat "$f" 2>/dev/null) || die "cannot read $f: the gateway cannot tell whether the kernel forwards"
  [ "$v" = 1 ] || die "net.ipv4.ip_forward is $v in $f, not 1: this container cannot route between the networks (Docker sets it to 1 on its host; compose sysctls are not allowed in a lab)"
}

wait_forever() { exec sleep 2147483647; }

gateway() {
  if [ "$DRY" = 1 ]; then
    IN="<inside-if>"; OUT="<outside-if>"; RIN="<inside-addr>"; ROUT="<outside-addr>"
  else
    check_forwarding
    set -- $(iface_in INSIDE); IN=${1:-}; RIN=${2:-}
    set -- $(iface_in OUTSIDE); OUT=${1:-}; ROUT=${2:-}
    [ -n "$IN" ] && [ -n "$OUT" ] || die "no interface on both networks (inside: '$IN', outside: '$OUT')"
  fi
  if in_list "$MODE" "$ONE_TO_ONE_MODES"; then snat=one-to-one; else snat=masquerade; fi
  echo "router: mode $MODE, SNAT $snat, $hosts inside host(s), inside $IN $RIN, outside $OUT $ROUT"
  # fail closed first: nothing is forwarded until the rules below allow it
  run iptables -P FORWARD DROP
  run iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  run iptables -A FORWARD -i "$OUT" -o "$IN" -m conntrack --ctstate DNAT -j ACCEPT
  k=0
  while [ "$k" -lt "$hosts" ]; do
    a=$(int_ip $(( alias_first + k ))); h=$(int_ip $(( host_first + k )))
    run ip addr add "$a/32" dev "$OUT"
    run iptables -t nat -A PREROUTING -i "$OUT" -d "$a" -j DNAT --to-destination "$h"
    k=$(( k + 1 ))
  done
  run iptables -t nat -A PREROUTING -i "$OUT" -d "$ROUT" -p tcp --dport "$port" -j DNAT --to-destination "$(int_ip "$victim"):$port"
  if [ "$snat" = one-to-one ]; then
    k=0
    for s in $sources; do
      p=$(int_ip $(( pool_first + k )))
      run ip addr add "$p/32" dev "$IN"
      run iptables -t nat -A POSTROUTING -o "$IN" -s "$s" -j SNAT --to-source "$p"
      k=$(( k + 1 ))
    done
  else
    run iptables -t nat -A POSTROUTING -o "$IN" -j MASQUERADE
  fi
  [ "$DRY" = 1 ] && return 0
  echo "router: rules installed"
  iptables -t nat -S
  iptables -S FORWARD
  ip -o -4 addr show
  touch /tmp/nat-ready
  wait_forever
}

hosts() {
  if [ "$DRY" = 1 ]; then
    IFC="<victim-if>"
  else
    vip=$(int_ip "$victim")
    IFC=$(ip -o -4 addr show | awk -v v="$vip" '{split($4, a, "/"); if (a[1] == v) print $2}')
    [ -n "$IFC" ] || die "no interface holds the victim address $vip: run this in the victim's network namespace"
  fi
  k=0
  while [ "$k" -lt "$hosts" ]; do
    run ip addr add "$(int_ip $(( host_first + k )))/32" dev "$IFC"
    k=$(( k + 1 ))
  done
  [ "$DRY" = 1 ] && return 0
  echo "router: $hosts inside host address(es) added to $IFC"
  ip -o -4 addr show
  touch /tmp/hosts-ready
  wait_forever
}

cmd=${1:-}
[ $# -le 2 ] || die "usage: router.sh gateway|hosts [--dry-run]"
# any other second argument (a typo such as --dryrun) must not fall through to installing real rules
case "${2:-}" in
  "") ;;
  --dry-run) DRY=1;;
  *) die "usage: router.sh gateway|hosts [--dry-run]";;
esac
case "$cmd" in
  gateway) load; gateway;;
  hosts) load; hosts;;
  *) die "usage: router.sh gateway|hosts [--dry-run]";;
esac
