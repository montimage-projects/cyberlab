#!/usr/bin/env python3
"""Disposable lab victim: a permissive HTTP server on TCP/80 and UDP listener on UDP/51002.

It never executes input. It exists so SFuzz has a camera-web-server stand-in and a UDP
listener that answers inside cyberlab's isolated network.
"""
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UDP_PORT = 51002
HTTP_PORT = 80


class CameraHandler(BaseHTTPRequestHandler):
    server_version = "CyberlabCamera/1.0"

    def _reply(self):
        body = b"cyberlab camera stand-in\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        self._reply()

    def do_HEAD(self):
        self._reply()

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        self._reply()

    def log_message(self, fmt, *args):
        return


def udp_listener():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", UDP_PORT))
    while True:
        data, peer = sock.recvfrom(65535)
        if data:
            sock.sendto(b"SFUZZ-UDP-ACK\n", peer)


def main():
    thread = threading.Thread(target=udp_listener, daemon=True)
    thread.start()
    server = ThreadingHTTPServer(("0.0.0.0", HTTP_PORT), CameraHandler)
    server.serve_forever()


if __name__ == "__main__":
    main()
