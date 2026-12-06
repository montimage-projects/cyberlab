#!/bin/bash
# tftp-hpa client: gen.sh <server> <mode>. An unknown mode exits 2 before sending anything.
set -euo pipefail
V="$1"; MODE="$2"
IMG=c2960x-universalk9-mz.152-7.E6.bin
case "$MODE" in
  tftp-os-image|tftp-os-upload|tftp-config) ;;
  *) echo "unknown mode $MODE (tftp-os-image, tftp-os-upload, tftp-config)" >&2; exit 2 ;;
esac
cd /tmp
sleep 2   # no /etc/services in the base image: tftp falls back to port 69 itself
case "$MODE" in
  tftp-os-image)    # T1542.005: the device boots from the rogue server: RRQ for the IOS image, octet mode
    tftp -v "$V" -m binary -c get "$IMG"
    head -c 18 "$IMG" | grep -q LAB-INERT-OS-IMAGE ;;
  tftp-os-upload)   # T1542.005: the attacker writes a modified image to the server: WRQ, octet mode
    for i in $(seq 0 255); do printf "\\$(printf %03o "$i")"; done > /tmp/block256
    { printf 'LAB-INERT-OS-IMAGE MODIFIED upload - not a real firmware\n'
      for _ in $(seq 1 64); do cat /tmp/block256; done; } > "$IMG"
    [ "$(stat -c %s "$IMG")" -eq 16441 ]   # 33 DATA blocks, the last one short
    tftp -v "$V" -m binary -c put "$IMG" ;;
  tftp-config)      # benign: the device fetches its startup config, netascii mode
    tftp -v "$V" -m netascii -c get startup-config.txt
    grep -q '^hostname lab-sw1' startup-config.txt ;;
esac
echo "mode $MODE done"
