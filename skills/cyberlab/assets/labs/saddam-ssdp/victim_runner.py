#!/usr/bin/env python3
"""Victim behaviour: idle during the attack, one ordinary SSDP discovery in benign mode."""
import os
import socket
import sys
import time

MSEARCH = (
    "M-SEARCH * HTTP/1.1\r\n"
    "HOST: 239.255.255.250:1900\r\n"
    "MAN: \"ssdp:discover\"\r\n"
    "MX: 2\r\n"
    "ST: ssdp:all\r\n\r\n"
).encode("ascii")


def benign():
    time.sleep(2)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    iface = os.environ.get("VICTIM_IP") or socket.gethostbyname(socket.gethostname())
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(iface))
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
    sock.settimeout(4)
    sock.sendto(MSEARCH, ("239.255.255.250", 1900))
    responses = 0
    try:
        while True:
            data, addr = sock.recvfrom(65535)
            responses += 1
            print("SSDP response from %s (%d bytes)" % (addr[0], len(data)), flush=True)
    except socket.timeout:
        pass
    print("sent one ordinary SSDP discovery; received %d response(s)" % responses, flush=True)
    time.sleep(1)


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "attack"
    if mode == "attack":
        time.sleep(60)
        return 0
    if mode == "benign":
        benign()
        return 0
    print("unknown mode: " + mode, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
