#!/bin/bash
# SNMP client: gen.sh <agent> <mode>. An unknown mode exits 2 before sending anything.
set -euo pipefail
V="$1"; MODE="$2"
case "$MODE" in
  snmp-enum|snmp-nms|snmp-nms-public) ;;
  *) echo "unknown mode $MODE (snmp-enum, snmp-nms, snmp-nms-public)" >&2; exit 2 ;;
esac
sleep 2
case "$MODE" in
  snmp-enum)          # T1602.001: Metasploit snmp_enum (reimplementation), SNMPv1 community public
    python3 /lab/snmp_enum_reimpl.py "$V" ;;
  snmp-nms)           # benign: NMS poller, SNMPv2c with its own community, 5 polls of uptime and interface 1 octets
    for i in 1 2 3 4 5; do
      snmpget -v2c -c lab-nms-ro -On "$V" 1.3.6.1.2.1.1.3.0 1.3.6.1.2.1.2.2.1.10.1 1.3.6.1.2.1.2.2.1.16.1
      sleep 2
    done ;;
  snmp-nms-public)    # benign hard negative: a poller still on SNMPv1 public, 5 polls, no walk
    for i in 1 2 3 4 5; do
      snmpget -v1 -c public -On "$V" 1.3.6.1.2.1.1.3.0 1.3.6.1.2.1.2.2.1.10.1
      sleep 2
    done ;;
esac
echo "mode $MODE done"
