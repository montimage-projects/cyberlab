#!/usr/bin/env python3
"""Minimal SSDP responder: answers M-SEARCH without checking whether the source is spoofed."""
import os
import socket

GROUP = "239.255.255.250"
PORT = 1900

RESPONSE = (
    "HTTP/1.1 200 OK\r\n"
    "CACHE-CONTROL: max-age=1800\r\n"
    "EXT:\r\n"
    "LOCATION: http://reflector.invalid/description.xml\r\n"
    "SERVER: cyberlab/1.0 UPnP/1.0 MiniSSDP/1.0\r\n"
    "ST: ssdp:all\r\n"
    "USN: uuid:cyberlab-reflector::upnp:rootdevice\r\n"
    "BOOTID.UPNP.ORG: 1\r\n"
    "CONFIGID.UPNP.ORG: 1\r\n"
    "X-Cyberlab-Padding: " + ("A" * 280) + "\r\n\r\n"
).encode("ascii")


def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("", PORT))
    iface = os.environ.get("REFLECTOR_IP") or socket.gethostbyname(socket.gethostname())
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                    socket.inet_aton(GROUP) + socket.inet_aton(iface))
    print("SSDP responder listening on UDP/%d and joined %s on %s" % (PORT, GROUP, iface), flush=True)
    while True:
        data, addr = sock.recvfrom(65535)
        if data.startswith(b"M-SEARCH"):
            sock.sendto(RESPONSE, addr)
            print("answered M-SEARCH from %s:%d with %d bytes" % (addr[0], addr[1], len(RESPONSE)), flush=True)


if __name__ == "__main__":
    main()
