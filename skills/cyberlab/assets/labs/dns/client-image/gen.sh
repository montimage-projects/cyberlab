#!/bin/sh
# dig client: gen.sh <server> <mode>. An unknown mode exits 2 before sending anything.
set -eu
V="$1"; MODE="$2"
case "$MODE" in
  dns-fastflux) for i in $(seq 1 15); do dig +noall +answer @"$V" www.flux.invalid A; sleep 1; done ;;
  dns-benign)   for i in $(seq 1 5); do
                  dig +noall +answer @"$V" www.corp.invalid A
                  dig +noall +answer @"$V" corp.invalid MX
                  dig +noall +answer @"$V" intranet.corp.invalid A
                  sleep 1
                done ;;
  *) echo "unknown mode $MODE (dns-fastflux, dns-benign)" >&2; exit 2 ;;
esac
