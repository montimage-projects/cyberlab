#!/usr/bin/env python3
"""Victim/peer UDP exchange for the arp-mitm lab.

The peer is a small camera stand-in: it sends a steady stream of UDP frames to
the victim, which acknowledges each one. Both containers first set the fixed,
locally administered MAC the mission documents, so relayed frames can be told
from direct frames in the capture."""
import fcntl
import os
import socket
import struct
import sys
import time

PORT = int(os.environ.get("STREAM_PORT", "5000"))
VICTIM_IP = os.environ.get("VICTIM_IP", "203.0.113.10")
PEER_IP = os.environ.get("PEER_IP", "203.0.113.20")
VICTIM_MAC = os.environ.get("VICTIM_MAC", "02:00:00:00:00:10").lower()
PEER_MAC = os.environ.get("PEER_MAC", "02:00:00:00:00:20").lower()
STREAM_SECONDS = float(os.environ.get("STREAM_SECONDS", "14"))
STREAM_INTERVAL = float(os.environ.get("STREAM_INTERVAL", "0.2"))


def set_mac(mac, ifname=b"eth0"):
    """Set eth0's MAC with ioctl; cap_add NET_ADMIN permits it, no sysctl or privileged mode."""
    octets = bytes(int(part, 16) for part in mac.split(":"))
    if len(octets) != 6:
        raise ValueError(f"bad MAC address {mac!r}")
    ifreq = struct.pack("16sH6B8s", ifname, socket.AF_UNIX, *octets, b"\x00" * 8)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        fcntl.ioctl(sock.fileno(), 0x8924, ifreq)   # SIOCSIFHWADDR
    finally:
        sock.close()


def victim():
    set_mac(VICTIM_MAC)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", PORT))
    print(f"victim listening on {VICTIM_IP}:{PORT}", flush=True)
    while True:
        data, addr = sock.recvfrom(2048)
        if data.startswith(b"frame "):
            sock.sendto(b"ack " + data, addr)


def peer():
    set_mac(PEER_MAC)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(0.08)
    deadline = time.monotonic() + STREAM_SECONDS
    sent = acked = 0
    while time.monotonic() < deadline:
        sent += 1
        try:
            sock.sendto(f"frame {sent}".encode(), (VICTIM_IP, PORT))
        except OSError as exc:
            print(f"peer send {sent} failed: {exc}", flush=True)
        try:
            data, _addr = sock.recvfrom(2048)
            if data == f"ack frame {sent}".encode():
                acked += 1
        except socket.timeout:
            pass
        time.sleep(STREAM_INTERVAL)
    print(f"peer sent {sent} frame(s), received {acked} ack(s)", flush=True)


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("victim", "peer"):
        print("usage: udp_echo.py victim|peer", file=sys.stderr)
        sys.exit(2)
    (victim if sys.argv[1] == "victim" else peer)()
