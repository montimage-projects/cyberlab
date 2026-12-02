"""Host-tagging lab client.

MODE attack: a closed-port connect scan, then ordinary HTTP requests.
MODE attack-arp: the same scan, then ARP requests only.
MODE attack-expiry: the same scan, then ordinary HTTP requests across a stated expiry.
MODE benign: ordinary HTTP requests only.

Usage: host_tagging.py <host> <attack|attack-arp|attack-expiry|benign> <generator|client>
Standard library only.
"""
import fcntl
import socket
import struct
import sys
import time

SCAN_FIRST, SCAN_LAST = 8100, 8139
HTTP_PERIOD_S = 1.0
EXPIRY_S = 6.0
IFACE = "eth0"

ATTACK_HTTP_COUNT = 10
EXPIRY_HTTP_COUNT = 14
BENIGN_HTTP_COUNT = 10
ARP_COUNT = 8
CLIENT_COUNTS = {
    "attack": 16,
    "attack-arp": 15,
    "attack-expiry": 21,
    "benign": 16,
}


def http_get(host):
    """One ordinary HTTP request, closed before returning."""
    with socket.create_connection((host, 80), timeout=3) as s:
        s.sendall(b"GET / HTTP/1.1\r\nHost: victim.invalid\r\nConnection: close\r\n\r\n")
        s.recv(256)


def http_loop(host, count, label):
    for i in range(count):
        try:
            http_get(host)
            print(f"{label} HTTP request {i + 1}/{count}", flush=True)
        except OSError as exc:
            print(f"{label} HTTP request {i + 1}/{count} failed: {exc}", flush=True)
            raise
        if i + 1 < count:
            time.sleep(HTTP_PERIOD_S)


def port_scan(host):
    """Connect-scan a small closed high-port range; the victim answers RST at once."""
    open_ports = []
    for port in range(SCAN_FIRST, SCAN_LAST + 1):
        with socket.socket() as s:
            s.settimeout(0.3)
            if s.connect_ex((host, port)) == 0:
                open_ports.append(port)
    print(f"scan complete: {SCAN_FIRST}-{SCAN_LAST}, open: {open_ports}", flush=True)
    if open_ports:
        raise RuntimeError(f"scan range unexpectedly hit open port(s): {open_ports}")


def iface_ipv4(iface):
    """The IPv4 address Linux bound to iface (SIOCGIFADDR), without a DNS lookup."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        req = struct.pack("256s", iface[:15].encode())
        return socket.inet_ntoa(fcntl.ioctl(s.fileno(), 0x8915, req)[20:24])


def arp_request(iface, target_ip):
    """Send one ordinary broadcast ARP request for target_ip from this container."""
    with open(f"/sys/class/net/{iface}/address") as f:
        src_mac_text = f.read().strip()
    src_mac = bytes.fromhex(src_mac_text.replace(":", ""))
    src_ip = socket.inet_aton(iface_ipv4(iface))
    target = socket.inet_aton(target_ip)
    arp = struct.pack(
        "!HHBBH6s4s6s4s",
        1,          # Ethernet hardware type
        0x0800,     # IPv4 protocol type
        6, 4,       # hardware and protocol address lengths
        1,          # request
        src_mac,
        src_ip,
        b"\x00" * 6,
        target,
    )
    frame = b"\xff" * 6 + src_mac + b"\x08\x06" + arp
    frame = frame.ljust(60, b"\x00")
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as s:
        s.bind((iface, 0))
        s.send(frame)


def arp_loop(host, count):
    target_ip = socket.gethostbyname(host)
    for i in range(count):
        arp_request(IFACE, target_ip)
        print(f"tagged-host ARP request {i + 1}/{count}", flush=True)
        if i + 1 < count:
            time.sleep(HTTP_PERIOD_S)


def generator(host, mode):
    time.sleep(4)  # the background client starts first, so it is present before the act
    if mode in ("attack", "attack-arp", "attack-expiry"):
        port_scan(host)
        time.sleep(0.5)
    if mode == "attack":
        http_loop(host, ATTACK_HTTP_COUNT, "tagged-host")
    elif mode == "attack-arp":
        arp_loop(host, ARP_COUNT)
    elif mode == "attack-expiry":
        print(f"expiry case: {EXPIRY_S:.0f} s after the scan", flush=True)
        http_loop(host, EXPIRY_HTTP_COUNT, "tagged-host")
    elif mode == "benign":
        http_loop(host, BENIGN_HTTP_COUNT, "benign-generator")
    else:
        raise ValueError(f"mode '{mode}' is not attack, attack-arp, attack-expiry or benign")


def client(host, mode):
    time.sleep(2)
    http_loop(host, CLIENT_COUNTS.get(mode, 0), "background-client")


def main():
    if len(sys.argv) != 4:
        raise SystemExit("Usage: host_tagging.py <host> <attack|attack-arp|attack-expiry|benign> <generator|client>")
    host, mode, role = sys.argv[1:]
    if mode not in CLIENT_COUNTS:
        raise SystemExit(f"Error: mode '{mode}' is not attack, attack-arp, attack-expiry or benign.")
    if role == "generator":
        generator(host, mode)
    elif role == "client":
        client(host, mode)
    else:
        raise SystemExit(f"Error: role '{role}' is not generator or client.")


if __name__ == "__main__":
    main()
