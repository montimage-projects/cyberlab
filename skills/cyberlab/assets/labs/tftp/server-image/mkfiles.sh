#!/bin/bash
# Build-time: write the lab's inert TFTP files (deterministic). Nothing here is executable code.
# The "OS image" is a text header then 48 KiB of sha256-chain filler: 97 DATA blocks of 512 bytes.
set -euo pipefail
D=/srv/tftp
IMG=$D/c2960x-universalk9-mz.152-7.E6.bin
HDR='LAB-INERT-OS-IMAGE v15.2(7)E6 lab build MODIFIED by rogue TFTP server - not a real firmware'
mkdir -p "$D"
{ printf '%s\n' "$HDR"
  h=rogue
  for _ in $(seq 1 1536); do            # 1536 x 32 bytes = 48 KiB; each digest goes straight to the file
    h=$(printf '%s' "$h" | sha256sum | cut -c1-64)
    printf "$(printf '%s' "$h" | sed 's/../\\x&/g')"
  done; } > "$IMG"
size=$(stat -c %s "$IMG")
[ "$size" -eq $(( ${#HDR} + 1 + 49152 )) ] || { echo "image size $size" >&2; exit 1; }
[ $(( size % 512 )) -ne 0 ] || { echo "image size is a multiple of 512" >&2; exit 1; }
printf '%s\n' '! lab switch startup-config (benign)' 'hostname lab-sw1' 'interface Vlan1' \
  ' ip address 198.51.100.140 255.255.255.224' 'end' > "$D/startup-config.txt"
chown -R tftp:tftp "$D"
chmod 0755 "$D"; chmod 0644 "$D/startup-config.txt"
chmod 0666 "$IMG"   # tftpd-hpa overwrites only world-writable files (tftp-os-upload)
