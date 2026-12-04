#!/usr/bin/env python3
"""Lab-only reimplementation of Mirai's documented scanner/brute-force wire behaviour.

This is not Mirai code and implements none of its bot, loader, killer or C2 logic.  The
public scanner.c documents two wire facts reproduced here for detection-test traffic:
SYNs go mostly to TCP/23 with about one in ten to TCP/2323, and the SYN sequence number
equals the destination IPv4 address.  Scan targets are generated only inside the lab's
RFC 5737 subnet; the script refuses any other subnet.

Usage: mirai_reimpl.py <host> <scan|bruteforce|benign>
"""
import ipaddress
import os
import random
import socket
import struct
import sys
import time
import warnings

TESTNETS = tuple(ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))
# Entries documented in the public Mirai credential table.  The victim knows only admin:admin.
PUBLIC_TABLE = [
    ("root", "xc3511"), ("root", "vizxv"), ("root", "admin"), ("admin", "admin"),
    ("root", "888888"), ("root", "xmhdipc"), ("root", "default"), ("root", "juantech"),
    ("root", "123456"), ("root", "54321"), ("support", "support"), ("admin", "password"),
    ("admin", "12345"),
]
BRUTE_FORCE_SEQUENCE = [("admin", "password"), ("admin", "12345"), ("admin", "admin")]


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    total = (total >> 16) + (total & 0xffff)
    total += total >> 16
    return (~total) & 0xffff


def syn_packet(src_ip, dst_ip, dst_port, src_port, ident):
    """One IPv4/TCP SYN whose sequence number is the destination IPv4 integer."""
    src = ipaddress.ip_address(src_ip).packed
    dst = ipaddress.ip_address(dst_ip).packed
    seq = int(ipaddress.ip_address(dst_ip))
    ver_ihl, tos, ttl, proto = 0x45, 0, 64, socket.IPPROTO_TCP
    ip_len = 20 + 20
    iphdr0 = struct.pack("!BBHHHBBH4s4s", ver_ihl, tos, ip_len, ident, 0, ttl, proto, 0, src, dst)
    ip_sum = checksum(iphdr0)
    iphdr = struct.pack("!BBHHHBBH4s4s", ver_ihl, tos, ip_len, ident, 0, ttl, proto, ip_sum, src, dst)
    offset_flags = (5 << 12) | 0x002  # data offset 5, SYN
    window = random.randrange(1024, 65535)
    tcph0 = struct.pack("!HHLLHHHH", src_port, dst_port, seq, 0, offset_flags, window, 0, 0)
    pseudo = src + dst + struct.pack("!BBH", 0, proto, len(tcph0))
    tcp_sum = checksum(pseudo + tcph0)
    tcph = struct.pack("!HHLLHHHH", src_port, dst_port, seq, 0, offset_flags, window, tcp_sum, 0)
    return iphdr + tcph


def lab_subnet():
    raw = os.environ.get("SCAN_SUBNET", "198.51.100.224/27")
    try:
        subnet = ipaddress.ip_network(raw, strict=True)
    except ValueError as exc:
        sys.exit(f"Error: SCAN_SUBNET {raw!r} is not an IPv4 network: {exc}")
    if subnet.version != 4 or not any(subnet.subnet_of(n) for n in TESTNETS):
        sys.exit(f"Error: SCAN_SUBNET {subnet} is outside the RFC 5737 TEST-NET ranges; refusing to scan it.")
    return subnet


def scan_targets(subnet, victim_ip):
    """Deterministic scan list: victim plus unheld lab addresses, 9:1 ports 23/2323."""
    victim = ipaddress.ip_address(victim_ip)
    hosts = list(subnet.hosts())
    unheld = [str(ip) for ip in hosts if ip not in (victim, ipaddress.ip_address(os.environ.get("GENERATOR_IP", "198.51.100.226")))]
    if victim not in hosts:
        sys.exit(f"Error: victim {victim} is outside scan subnet {subnet}.")
    # Unheld targets prove the ARP broadcast rate; their IP packets cannot be delivered
    # because no Ethernet target answers.  The victim then takes the visible SYN stream:
    # 26 probes, with i % 10 == 0 selecting 2323 as scanner.c does (3/26, about 1 in 10).
    arp_probes = [(ip, 2323 if i % 10 == 0 else 23) for i, ip in enumerate(unheld[:24])]
    victim_probes = [(str(victim), 2323 if i % 10 == 0 else 23) for i in range(26)]
    return arp_probes + victim_probes


def send_scan(host):
    subnet = lab_subnet()
    victim_ip = os.environ.get("VICTIM_IP") or socket.gethostbyname(host)
    targets = scan_targets(subnet, victim_ip)
    src_ip = socket.gethostbyname(socket.gethostname())
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    except PermissionError:
        sys.exit("Error: raw socket needs NET_RAW in the generator container.")
    random.seed(38)
    for i, (dst, port) in enumerate(targets):
        pkt = syn_packet(src_ip, dst, port, 40000 + i, (38000 + i) & 0xffff)
        sock.sendto(pkt, (dst, port))
        time.sleep(0.015)
    print(f"scan: sent {len(targets)} documented Mirai-style SYN attempts inside {subnet}; "
          f"26 victim probes carry the visible 23/2323 split")


def telnet_attempt(host, user, password, timeout=5):
    """One credential attempt on its own TCP connection; True only on a shell prompt."""
    # Imported here, not at module level: telnetlib was removed in Python 3.13, and only this
    # function needs it. The generator runs on python:3.12-slim (docker-compose.yml), while the
    # host-side tests import this module without sending traffic, on any Python version.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        import telnetlib
    try:
        tn = telnetlib.Telnet(host, 23, timeout)
        banner = tn.read_until(b"login:", timeout)
        if not banner.endswith(b"login:"):
            tn.close()
            return False
        tn.write(user.encode() + b"\r\n")
        prompt = tn.read_until(b"Password:", timeout)
        if not prompt.endswith(b"Password:"):
            tn.close()
            return False
        tn.write(password.encode() + b"\r\n")
        idx, _match, _data = tn.expect([rb"[Ll]ogin incorrect", rb"[$#]"], timeout)
        if idx == 1:
            tn.write(b"exit\r\n")
            time.sleep(0.1)
            tn.close()
            return True
        tn.close()
        return False
    except (EOFError, OSError, socket.timeout):
        return False


def brute_force(host):
    results = []
    for user, password in BRUTE_FORCE_SEQUENCE:
        ok = telnet_attempt(host, user, password)
        results.append((user, password, ok))
        print(("login ok " if ok else "login failed ") + user)
        time.sleep(0.25)
    print(f"bruteforce: {sum(1 for _user, _password, ok in results if not ok)} failed before {sum(1 for _user, _password, ok in results if ok)} success")
    if not any(ok for _user, _password, ok in results) or results[-1][2] is not True:
        sys.exit("Error: bruteforce goal not met (the final documented admin:admin attempt did not succeed).")


def benign(host):
    ok = 0
    for _ in range(2):
        ok += telnet_attempt(host, "admin", "admin")
        time.sleep(0.5)
    print(f"benign: {ok} ordinary telnet login(s)")
    if ok < 1:
        sys.exit("Error: benign goal not met (no ordinary admin login).")


def main():
    if len(sys.argv) != 3 or sys.argv[2] not in ("scan", "bruteforce", "benign"):
        sys.exit("usage: mirai_reimpl.py <host> <scan|bruteforce|benign>")
    host, mode = sys.argv[1:]
    if mode not in ("scan", "bruteforce", "benign"):
        sys.exit(f"Error: mode '{mode}' is not scan, bruteforce or benign.")
    time.sleep(2)  # let tcpdump start
    if mode == "scan":
        send_scan(host)
    elif mode == "bruteforce":
        brute_force(host)
    else:
        benign(host)


if __name__ == "__main__":
    main()
