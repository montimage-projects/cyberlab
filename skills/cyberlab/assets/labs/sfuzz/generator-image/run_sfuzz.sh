#!/bin/sh
set -eu

host=${1:-victim}
mode=${2:-attack-tcp}
sfuzz=/usr/local/bin/sfuzz

sleep 2
case "$mode" in
  attack-tcp)
    exec "$sfuzz" -T -S "$host" -p 80 -t 150 -f /opt/sfuzz/sfuzz-tcp.cfg
    ;;
  attack-udp)
    exec "$sfuzz" -U -S "$host" -p 51002 -t 150 -f /opt/sfuzz/sfuzz-udp.cfg
    ;;
  benign)
    "$sfuzz" -T -S "$host" -p 80 -t 150 -f /opt/sfuzz/sfuzz-benign-tcp.cfg
    exec "$sfuzz" -U -S "$host" -p 51002 -t 150 -f /opt/sfuzz/sfuzz-benign-udp.cfg
    ;;
  *)
    echo "unknown mode: $mode" >&2
    exit 2
    ;;
esac
