#!/usr/bin/env python3
"""Outside traffic for the nat-gateway cyberlab lab: attackers, benign users and the gating coordinator.

  nat_traffic.py source attacker <mode> <name>
  nat_traffic.py source user <mode> <name>
      One outside source. It sends only when <mode> is in its SEND_MODES (docker-compose.yml); otherwise
      it stays idle. Every request goes to TARGET (the router's outside address), never to an inside
      address: the router port-forwards TARGET:80 to the victim and translates the source.
        attacker, attack-scan  TCP connect scan of the INSIDE_HOSTS scan aliases SCAN_ALIAS_FIRST.. on
                               SCAN_PORTS, one connection every PACE s; port 80 must answer on every
                               host and every other port must refuse (RST), or the source fails
        attacker, other modes  ATTEMPTS basic-auth logins to /admin/ with wrong passwords, one fresh
                               connection every PACE s; each must get 401
        user                   USER_REQUESTS ordinary GET / (200 each), then one login to /admin/ with
                               the lab account sent pre-emptively (200), one request every 0.5 s
      It always writes /coord/<name>.done; on any error it also writes /coord/<name>.fail.

  nat_traffic.py coordinate <mode> <name>...
      The gating generator. It sends nothing and waits for every named source's done-file (fails on a
      .fail marker or after WAIT_SECONDS).

An unknown mode, or a knob (ATTEMPTS, PACE, USER_REQUESTS, INSIDE_HOSTS, SCAN_PORTS) that is set but
unparsable or out of range, fails the source instead of falling back to a default. Standard library
only. Exit: 0 ok, 1 a failed source or coordinator, 2 a usage error.
"""
import base64
import errno
import ipaddress
import math
import os
import socket
import sys
import time

MODES = ("attack", "benign", "attack-one-to-one", "attack-scan")
SCAN_MODE = "attack-scan"
STARTUP_SECONDS = 2.0
USER_PACE = 0.5
WAIT_SECONDS = 240.0   # below cyberlab's default CYBERLAB_TIMEOUT (300 s)
COORD_DIR = "/coord"
# Lab-only values: labuser:labpass is the throwaway account in the lab's htpasswd; the attackers'
# guesses are common passwords and never the real one.
LOGIN_USER, LOGIN_PASSWORD = "labuser", "labpass"
GUESSES = ("123456", "password", "admin", "qwerty", "letmein", "welcome", "monkey", "dragon",
           "111111", "abc123")


class KnobError(ValueError):
    """An env knob that is set but unparsable or out of range: the source fails, never defaults."""


def int_knob(name, default, low, high=None):
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        raise KnobError(f"{name}={raw!r} is not an integer") from None
    if value < low or (high is not None and value > high):
        raise KnobError(f"{name}={raw!r} is out of range ({low}-{high if high is not None else 'any'})")
    return value


def float_knob(name, default, low):
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = float(raw)
    except ValueError:
        raise KnobError(f"{name}={raw!r} is not a number") from None
    if not math.isfinite(value) or value < low:
        raise KnobError(f"{name}={raw!r} is out of range (a finite number >= {low})")
    return value


def ports_knob(name, default):
    raw = os.environ.get(name, default)
    try:
        ports = [int(p) for p in raw.split(",")]
    except ValueError:
        raise KnobError(f"{name}={raw!r} is not a comma-separated port list") from None
    if not ports or any(not 1 <= p <= 65535 for p in ports) or len(set(ports)) != len(ports) or 80 not in ports:
        raise KnobError(f"{name}={raw!r} must list distinct ports 1-65535 including 80")
    return ports


def address_knob(name):
    raw = os.environ.get(name, "")
    try:
        return ipaddress.IPv4Address(raw)
    except ValueError:
        raise KnobError(f"{name}={raw!r} is not an IPv4 address") from None


def guesses(count):
    """count wrong passwords: the common list, then the same words with a number appended."""
    return [GUESSES[i % len(GUESSES)] + (str(i // len(GUESSES)) if i >= len(GUESSES) else "") for i in range(count)]


def http_status(host, path, agent, auth=None, port=80):
    """One fresh connection (new source port): GET path, return the response's status code."""
    head = [f"GET {path} HTTP/1.1", f"Host: {host}", f"User-Agent: {agent}", "Connection: close"]
    if auth:
        token = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
        head.append(f"Authorization: Basic {token}")
    request = ("\r\n".join(head) + "\r\n\r\n").encode()
    data = b""
    with socket.create_connection((host, port), timeout=3.0) as sock:
        sock.settimeout(3.0)
        sock.sendall(request)
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    parts = data.split(b" ", 2)
    if len(parts) < 2 or not parts[0].startswith(b"HTTP/") or not parts[1].isdigit():
        raise RuntimeError(f"no HTTP status line from {host}:{port}{path}")
    return int(parts[1])


def tcp_probe(host, port):
    """'open' or 'closed' (RST); anything else (a timeout, no route) raises."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(2.0)
        rc = sock.connect_ex((str(host), port))
    if rc == 0:
        return "open"
    if rc == errno.ECONNREFUSED:
        return "closed"
    raise RuntimeError(f"{host}:{port} gave {errno.errorcode.get(rc, rc)}, not an answer or a reset")


def brute_force(name, target):
    attempts = int_knob("ATTEMPTS", 30, 1, 1000)
    pace = float_knob("PACE", 0.2, 0.0)
    agent = f"cyberlab-bruteforce/1.0 ({name})"
    time.sleep(STARTUP_SECONDS)
    for i, password in enumerate(guesses(attempts), 1):
        code = http_status(target, "/admin/", agent, (LOGIN_USER, password))
        if code != 401:
            raise RuntimeError(f"login {i} with a wrong password got {code}, not 401")
        time.sleep(pace)
    print(f"{name}: {attempts} wrong basic-auth logins to {target}:80/admin/, each answered 401", flush=True)


def scan(name):
    hosts = int_knob("INSIDE_HOSTS", 20, 1, 254)
    first = address_knob("SCAN_ALIAS_FIRST")
    ports = ports_knob("SCAN_PORTS", "22,80,443,445,3389")
    pace = float_knob("PACE", 0.2, 0.0)
    time.sleep(STARTUP_SECONDS)
    wrong = []
    for k in range(hosts):
        host = first + k
        for port in ports:
            state = tcp_probe(host, port)
            if state != ("open" if port == 80 else "closed"):
                wrong.append(f"{host}:{port} {state}")
            time.sleep(pace)
    if wrong:
        raise RuntimeError("unexpected port states: " + ", ".join(wrong))
    print(f"{name}: scanned {hosts} host(s) x {len(ports)} port(s) through the scan aliases from {first}: "
          "80 open on every host, the rest closed", flush=True)


def browse(name, target):
    requests = int_knob("USER_REQUESTS", 5, 1, 1000)
    agent = f"Mozilla/5.0 (X11; Linux x86_64) cyberlab-user ({name})"
    time.sleep(STARTUP_SECONDS)
    for i in range(requests):
        code = http_status(target, "/", agent)
        if code != 200:
            raise RuntimeError(f"GET / {i + 1} got {code}, not 200")
        time.sleep(USER_PACE)
    code = http_status(target, "/admin/", agent, (LOGIN_USER, LOGIN_PASSWORD))
    if code != 200:
        raise RuntimeError(f"the login with the lab account got {code}, not 200")
    print(f"{name}: {requests} GET / and one successful login to {target}:80/admin/", flush=True)


def run_source(role, mode, name):
    done = os.path.join(COORD_DIR, name + ".done")
    fail = os.path.join(COORD_DIR, name + ".fail")
    try:
        if mode not in MODES:
            raise KnobError(f"unknown mode {mode!r} (modes: {', '.join(MODES)})")
        if role not in ("attacker", "user"):
            raise KnobError(f"unknown role {role!r} (attacker or user)")
        if mode not in os.environ.get("SEND_MODES", "").split():
            print(f"{name}: idle in {mode} mode", flush=True)
            return 0
        target = str(address_knob("TARGET"))
        if role == "user":
            browse(name, target)
        elif mode == SCAN_MODE:
            scan(name)
        else:
            brute_force(name, target)
        return 0
    except Exception as exc:   # noqa: BLE001 - any failure must leave a marker the coordinator sees
        try:
            with open(fail, "w") as f:
                f.write(f"{name}: {exc}\n")
        except OSError:
            pass
        print(f"{name}: FAILED: {exc}", file=sys.stderr, flush=True)
        return 1
    finally:
        try:
            with open(done, "w") as f:
                f.write(name + "\n")
        except OSError:
            pass


def run_coordinate(mode, names):
    if mode not in MODES:
        print(f"generator: FAILED: unknown mode {mode!r} (modes: {', '.join(MODES)})", file=sys.stderr, flush=True)
        return 1
    time.sleep(STARTUP_SECONDS)
    deadline = time.time() + WAIT_SECONDS
    while True:
        failed = [n for n in names if os.path.exists(os.path.join(COORD_DIR, n + ".fail"))]
        if failed:
            print(f"generator: source(s) reported failure: {', '.join(failed)}", file=sys.stderr, flush=True)
            return 1
        missing = [n for n in names if not os.path.exists(os.path.join(COORD_DIR, n + ".done"))]
        if not missing:
            print(f"generator: all {len(names)} source(s) finished ({mode} mode); the generator sent nothing", flush=True)
            return 0
        if time.time() >= deadline:
            print(f"generator: timed out waiting for source(s): {', '.join(missing)}", file=sys.stderr, flush=True)
            return 1
        time.sleep(0.5)


def main(argv):
    if len(argv) >= 3 and argv[0] == "coordinate":
        return run_coordinate(argv[1], argv[2:])
    if len(argv) == 4 and argv[0] == "source":
        return run_source(argv[1], argv[2], argv[3])
    print("usage: nat_traffic.py source attacker|user <mode> <name> | coordinate <mode> <name>...", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
