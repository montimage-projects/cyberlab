#!/usr/bin/env python3
"""Baseline-then-deviation HTTP traffic for the multi-client-baseline lab."""
import os
import socket
import sys
import time

LEARN_SECONDS = float(os.environ.get("LEARN_SECONDS", "8"))
DEVIATION_SECONDS = float(os.environ.get("DEVIATION_SECONDS", "8"))
STARTUP_SECONDS = 2.0
BASELINE_INTERVAL = 0.6
SPIKE_INTERVAL = 0.15
MODES = ("new-port", "new-port-benign", "rate-spike", "rate-spike-benign")


def http_get(host, port, path="/"):
    request = (
        f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
        "User-Agent: cyberlab-baseline/1.0\r\nConnection: close\r\n\r\n"
    ).encode()
    try:
        with socket.create_connection((host, port), timeout=1.5) as sock:
            sock.settimeout(1.5)
            sock.sendall(request)
            response = bytearray()
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response.extend(chunk)
    except OSError:
        return False
    return response.startswith((b"HTTP/1.1 200", b"HTTP/1.0 200"))


def pace(duration, interval, action):
    deadline = time.monotonic() + duration
    next_at = time.monotonic()
    sent = failed = 0
    while time.monotonic() < deadline:
        sent += 1
        if not action(sent):
            failed += 1
        next_at += interval
        time.sleep(max(0.0, next_at - time.monotonic()))
    return sent, failed


def benign_client(host, role):
    time.sleep(1.0 if role == "client-a" else 1.3)
    interval = 0.9 if role == "client-a" else 1.1
    duration = STARTUP_SECONDS + LEARN_SECONDS + DEVIATION_SECONDS
    sent, failed = pace(duration, interval, lambda _n: http_get(host, 80))
    print(f"{role}: sent {sent} baseline request(s), {failed} failed", flush=True)
    return 1 if failed else 0


def generator(host, mode):
    time.sleep(STARTUP_SECONDS)
    sent, failed = pace(LEARN_SECONDS, BASELINE_INTERVAL, lambda _n: http_get(host, 80))
    print(f"generator: baseline sent {sent} request(s), {failed} failed", flush=True)
    if mode == "new-port":
        def both_ports(_n):
            base = http_get(host, 80)
            deviating = http_get(host, 8080, "/deviation")
            return base and deviating
        extra, extra_failed = pace(DEVIATION_SECONDS, BASELINE_INTERVAL, both_ports)
    elif mode == "rate-spike":
        extra, extra_failed = pace(DEVIATION_SECONDS, SPIKE_INTERVAL, lambda _n: http_get(host, 80, "/spike"))
    elif mode in ("new-port-benign", "rate-spike-benign"):
        extra, extra_failed = pace(DEVIATION_SECONDS, BASELINE_INTERVAL, lambda _n: http_get(host, 80))
    else:
        print(f"usage: baseline_client.py <host> {'|'.join(MODES)} generator|client-a|client-b", file=sys.stderr)
        return 2
    sent += extra
    failed += extra_failed
    print(f"generator: mode {mode} sent {sent} request burst(s), {failed} failed", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    if len(sys.argv) != 4:
        print(f"usage: baseline_client.py <host> {'|'.join(MODES)} generator|client-a|client-b", file=sys.stderr)
        sys.exit(2)
    host, mode, role = sys.argv[1:]
    if role in ("client-a", "client-b"):
        sys.exit(benign_client(host, role))
    if role != "generator" or mode not in MODES:
        print(f"usage: baseline_client.py <host> {'|'.join(MODES)} generator|client-a|client-b", file=sys.stderr)
        sys.exit(2)
    sys.exit(generator(host, mode))
