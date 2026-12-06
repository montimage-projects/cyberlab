#!/usr/bin/env python3
"""Benign background noise for the benign-noise lab: one mode per scenario, standard library only.

Usage:
  benign_noise.py serve <answer-ipv4>                 DNS (udp 53), SMB (tcp 445) and RDP (tcp 3389)
                                                      responders in the victim's network namespace
  benign_noise.py client <mode> <victim>              the gating generator: a HOME_NET workstation that
                                                      sends the client scenarios and, in the internet
                                                      modes, waits for every internet source
  benign_noise.py internet <mode> <victim> <name>     an internet source (internet-1 .. internet-3)
  benign_noise.py home <mode> <server> <name>         a device behind the home NAT router (home-1 .. home-5);
                                                      <server> is the router's inside address that it
                                                      DNATs to the victim

Modes: win-keepalive, tls-retry-reset, browser-cdn-burst, dns (client scenarios);
       rdp, smb, internet-scan (internet scenarios); tls-retry-reset-nat (home scenario, designed
       after the first post-hoc replay of the #91 rules: mechanism.md, *Second-pass variant*);
       dns-cdn, rdp-tls, tls-nosni, http-exe-download (real-tool scenarios: the workstation runs dig,
       rdesktop or curl against BIND, xrdp or nginx; issue #77, mechanism.md, *Real-tool scenarios*).
Every default is cited in mechanism.md (knob table); a knob that is set but unusable fails the run.
"""
import os
import select
import socket
import struct
import subprocess
import sys
import threading
import time

CLIENT_MODES = ("win-keepalive", "tls-retry-reset", "browser-cdn-burst", "dns")
INTERNET_MODES = ("rdp", "smb", "internet-scan")
HOME_MODES = ("tls-retry-reset-nat",)
# Real-tool scenarios (issue #77): the workstation drives a real client (dig, rdesktop, curl) against a real
# server (BIND, xrdp, nginx) and the trace reproduces a false-positive class measured on US26 batch 3.
REAL_TOOL_MODES = ("dns-cdn", "rdp-tls", "tls-nosni", "http-exe-download")
MODES = CLIENT_MODES + INTERNET_MODES + HOME_MODES + REAL_TOOL_MODES
INTERNET_SOURCES = ("internet-1", "internet-2", "internet-3")
# Five devices behind one home NAT router: the median number of devices on a home 2.4 GHz network
# (Grover et al., IMC 2013; mechanism.md, *Second-pass variant*). Each one is a pinned service.
HOME_DEVICES = ("home-1", "home-2", "home-3", "home-4", "home-5")
COORD_DIR = "/coord"
STARTUP_SECONDS = 2.0
# tls-retry-reset-nat: the generator publishes one start instant; every home device begins its
# retries at that instant (the aligned case, the most favourable one for a per-destination count).
START_FILE = "start-at"
START_LEAD_SECONDS = 2.0
# The official nginx:1.27-alpine image sets keepalive_timeout 65 in /etc/nginx/nginx.conf: an idle
# keep-alive connection is closed after 65 s, so a probe must leave before that.
NGINX_KEEPALIVE_TIMEOUT = 65
DNS_NAMES = ("www.example.invalid", "cdn.example.invalid", "fonts.example.invalid",
             "api.example.invalid", "telemetry.example.invalid")
DNS_TTL = 300
RDP_COOKIE_USER = "Administrator"
# dns-cdn: the names of the lab's CDN-style zone (servers-image/servers.sh rotates their A records). Each is
# resolved AAAA then A (RFC 8305), once, and again after its TTL has expired.
CDN_NAMES = ("www.shop.cdn.invalid", "img.shop.cdn.invalid", "api.app.cdn.invalid")
CDN_LOOKUP_ROUNDS = 2
# rdp-tls: one interactive connection by address, left at the login screen for this long, then closed.
RDP_SESSION_SECONDS = 8
# tls-nosni: an administrator opens an appliance web UI by address (no name, so no SNI: RFC 6066 section 3).
APPLIANCE_PORT = 8443
APPLIANCE_PATHS = ("/", "/login", "/api/status")
# http-exe-download: a browser on Windows (Chrome's reduced User-Agent string) opens a vendor download page,
# then downloads an installer and an update from it over plain HTTP.
BROWSER_HEADERS = (
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0.0.0 Safari/537.36",
    "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language: en-US,en;q=0.9",
    "Accept-Encoding: gzip, deflate",
    "Upgrade-Insecure-Requests: 1",
)
DOWNLOAD_PAGE = "/downloads/"
DOWNLOADS = ("/downloads/AppSetup-2.4.1.exe", "/updates/AppUpdate-2.4.2.exe")
USAGE = ("usage: benign_noise.py serve <answer-ipv4> | client <mode> <victim> | "
         "internet <mode> <victim> <name> | home <mode> <server> <name>   modes: " + "|".join(MODES))


class KnobError(ValueError):
    pass


def knob_int(name, default, low, high):
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise KnobError(f"{name}={raw!r} is not an integer") from None
    if not low <= value <= high:
        raise KnobError(f"{name}={value} is out of range ({low}..{high})")
    return value


def knob_ports(name, default):
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        ports = tuple(int(p) for p in raw.split(","))
    except ValueError:
        raise KnobError(f"{name}={raw!r} is not a comma-separated list of ports") from None
    if not ports or any(not 1 <= p <= 65535 for p in ports) or len(set(ports)) != len(ports):
        raise KnobError(f"{name}={raw!r} needs distinct ports in 1..65535")
    return ports


def client_knobs():
    return {
        "keepalive_seconds": knob_int("KEEPALIVE_SECONDS", 45, 1, NGINX_KEEPALIVE_TIMEOUT - 5),
        "pool": knob_int("POOL_CONNECTIONS", 6, 1, 64),
        "page_requests": knob_int("PAGE_REQUESTS", 71, 1, 1000),
        "syn_retries": knob_int("SYN_RETRIES", 2, 0, 10),
        "syn_retry_seconds": knob_int("SYN_RETRY_SECONDS", 3, 1, 30),
        "cdn_ttl": knob_int("CDN_TTL", 60, 1, 180),
        "cdn_records": knob_int("CDN_RECORDS", 8, 1, 16),
    }


# ---------------------------------------------------------------- HTTP helpers

def http_request(host_header, path):
    return (f"GET {path} HTTP/1.1\r\nHost: {host_header}\r\n"
            "User-Agent: cyberlab-benign-noise/1.0\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n").encode()


def read_response(sock):
    """Read one HTTP/1.1 response with a Content-Length body; return its status line."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("server closed before a full response header")
        buf += chunk
    head, body = buf.split(b"\r\n\r\n", 1)
    length = None
    for line in head.split(b"\r\n")[1:]:
        key, _, value = line.partition(b":")
        if key.strip().lower() == b"content-length":
            length = int(value.strip())
    if length is None:
        raise ConnectionError("response has no Content-Length")
    while len(body) < length:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("server closed inside a response body")
        body += chunk
    return head.split(b"\r\n", 1)[0].decode("latin-1")


def get_ok(sock, host_header, path):
    sock.sendall(http_request(host_header, path))
    status = read_response(sock)
    if not status.startswith("HTTP/1.1 200"):
        raise ConnectionError(f"GET {path} answered {status!r}")


# ---------------------------------------------------------------- raw TCP (win-keepalive)

ETH_P_ALL = 0x0003
PACKET_OUTGOING = 4


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def parse_tcp(frame):
    """(src, dst, sport, dport, seq, ack, flags, window, options, payload_len) of an IPv4/TCP
    Ethernet frame, or None."""
    if len(frame) < 34 or frame[12:14] != b"\x08\x00":
        return None
    ip = frame[14:]
    ihl = (ip[0] & 0x0F) * 4
    if ip[0] >> 4 != 4 or ip[9] != 6 or len(ip) < ihl + 20:
        return None
    total = struct.unpack("!H", ip[2:4])[0]
    tcp = ip[ihl:total]
    sport, dport, seq, ack, off_flags, window = struct.unpack("!HHIIHH", tcp[:16])
    doff = (off_flags >> 12) * 4
    return (socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20]), sport, dport, seq, ack,
            off_flags & 0x01FF, window, bytes(tcp[20:doff]), len(tcp) - doff)


class OutgoingTcpState(threading.Thread):
    """Remembers, per local port, the last segment this host sent to the server port: an idle
    connection's last segment carries SND.NXT and RCV.NXT, which the keep-alive probe needs."""

    def __init__(self, ifname, server_port):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        self.sock.bind((ifname, 0))
        self.sock.settimeout(0.5)
        self.server_port = server_port
        self.state = {}
        self.lock = threading.Lock()
        self.stopping = threading.Event()

    def run(self):
        while not self.stopping.is_set():
            try:
                frame, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            if addr[2] != PACKET_OUTGOING:
                continue
            seg = parse_tcp(frame)
            if seg is None or seg[3] != self.server_port:
                continue
            src, dst, sport, _dport, seq, ack, flags, window, options, plen = seg
            nxt = (seq + plen + (1 if flags & 0x02 else 0) + (1 if flags & 0x01 else 0)) & 0xFFFFFFFF
            with self.lock:
                self.state[sport] = {"src": src, "dst": dst, "snd_nxt": nxt, "rcv_nxt": ack,
                                     "window": window, "options": options}

    def get(self, sport):
        with self.lock:
            return dict(self.state[sport]) if sport in self.state else None

    def stop(self):
        self.stopping.set()
        self.join(2)
        self.sock.close()


def keepalive_packet(st, sport, dport):
    """A Windows-style keep-alive (RFC 1122 4.2.3.6): SEG.SEQ = SND.NXT-1 with one garbage octet
    0x00. The options of the connection's last segment are copied (timestamps unchanged)."""
    payload = b"\x00"
    options = st["options"]
    seq = (st["snd_nxt"] - 1) & 0xFFFFFFFF
    doff = (20 + len(options)) // 4
    header = struct.pack("!HHIIBBHHH", sport, dport, seq, st["rcv_nxt"], doff << 4, 0x10,
                         st["window"], 0, 0) + options
    src, dst = socket.inet_aton(st["src"]), socket.inet_aton(st["dst"])
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(header) + len(payload))
    csum = checksum(pseudo + header + payload)
    tcp = header[:16] + struct.pack("!H", csum) + header[18:] + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0x4000, 64, 6, 0, src, dst)
    return ip + tcp


def win_keepalive(victim, knobs):
    pool, idle = knobs["pool"], knobs["keepalive_seconds"]
    sniffer = OutgoingTcpState("eth0", 80)
    sniffer.start()
    socks = []
    raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    try:
        for i in range(pool):
            s = socket.create_connection((victim, 80), timeout=5)
            socks.append(s)
            get_ok(s, "www.example.invalid", "/" if i == 0 else f"/static/asset-{i:02d}.js")
        idle_from = time.monotonic()
        print(f"generator: {pool} pooled HTTP connection(s) idle; keep-alive after {idle} s", flush=True)
        time.sleep(max(0.0, idle_from + idle - time.monotonic()))
        for s in socks:
            sport = s.getsockname()[1]
            st = sniffer.get(sport)
            if st is None:
                raise RuntimeError(f"no outgoing segment recorded for local port {sport}")
            raw.sendto(keepalive_packet(st, sport, 80), (victim, 0))
        print(f"generator: sent {pool} one-byte keep-alive probe(s)", flush=True)
        deadline = time.monotonic() + NGINX_KEEPALIVE_TIMEOUT - idle + 20
        open_socks = list(socks)
        while open_socks:
            left = deadline - time.monotonic()
            if left <= 0:
                raise RuntimeError(f"{len(open_socks)} connection(s) still open: the server never closed them")
            ready, _, _ = select.select(open_socks, [], [], left)
            for s in ready:
                if s.recv(4096) == b"":
                    open_socks.remove(s)
        print(f"generator: the server closed all {pool} idle connection(s)", flush=True)
    finally:
        for s in socks:
            s.close()
        raw.close()
        sniffer.stop()


# ---------------------------------------------------------------- other client scenarios

def refused_with_retries(victim, port, attempts, gap):
    """Winsock-style connect to a closed port: after each RST/ACK the SYN is sent again from the
    same local port, without backoff, until the retries are used up. Returns the refusals seen."""
    probe = socket.socket()
    probe.bind(("", 0))
    sport = probe.getsockname()[1]
    probe.close()
    refused = 0
    for attempt in range(attempts):
        if attempt:
            time.sleep(gap)
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("", sport))
            s.settimeout(5)
            s.connect((victim, port))
        except ConnectionRefusedError:
            refused += 1
        else:
            raise RuntimeError(f"port {port} accepted a connection; it must stay closed")
        finally:
            s.close()
    return refused


def tls_retry_reset(victim, knobs, label="generator"):
    attempts, pool = 1 + knobs["syn_retries"], knobs["pool"]
    results, errors = [], []

    def one():
        try:
            results.append(refused_with_retries(victim, 443, attempts, knobs["syn_retry_seconds"]))
        except Exception as exc:   # reported below; a thread cannot raise into main
            errors.append(exc)

    threads = [threading.Thread(target=one) for _ in range(pool)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if errors:
        raise RuntimeError(f"HTTPS retry failed: {errors[0]}")
    print(f"{label}: {pool} HTTPS connection(s) x {attempts} SYN(s): {sum(results)} RST/ACK refusal(s)", flush=True)


def browser_cdn_burst(victim, knobs):
    pool, total = knobs["pool"], knobs["page_requests"]
    first = socket.create_connection((victim, 80), timeout=5)
    socks = [first]
    try:
        get_ok(first, "www.example.invalid", "/")
        socks += [socket.create_connection((victim, 80), timeout=5) for _ in range(pool - 1)]
        paths = [f"/static/asset-{n:02d}" + (".js", ".css", ".png", ".woff2")[n % 4] for n in range(1, total)]
        errors = []

        def fetch(sock, mine):
            try:
                for path in mine:
                    get_ok(sock, "www.example.invalid", path)
            except Exception as exc:   # reported below; a thread cannot raise into main
                errors.append(exc)

        threads = [threading.Thread(target=fetch, args=(s, paths[i::pool])) for i, s in enumerate(socks)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        if errors:
            raise RuntimeError(f"page load failed: {errors[0]}")
    finally:
        for s in socks:
            s.close()
    print(f"generator: page load of {total} request(s) over {pool} connection(s)", flush=True)


def dns_query(qid, name, qtype):
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!HH", qtype, 1)


def dns_lookups(victim, _knobs):
    answered = 0
    for n, name in enumerate(DNS_NAMES):
        for qtype in (28, 1):   # AAAA first, then A (RFC 8305 section 3)
            qid = 0x1000 + n * 2 + (qtype == 1)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(2)
                s.sendto(dns_query(qid, name, qtype), (victim, 53))
                reply, _ = s.recvfrom(512)
            if struct.unpack("!H", reply[:2])[0] != qid or not reply[2] & 0x80 or reply[3] & 0x0F:
                raise RuntimeError(f"bad DNS answer for {name} type {qtype}")
            answered += 1
        time.sleep(0.2)
    print(f"generator: {answered} DNS answer(s) for {len(DNS_NAMES)} name(s)", flush=True)


# ---------------------------------------------------------------- internet scenarios

def tpkt(payload):
    return struct.pack("!BBH", 3, 0, 4 + len(payload)) + payload


def rdp_connection_request(user):
    """X.224 Connection Request with a routing cookie and an RDP Negotiation Request
    ([MS-RDPBCGR] 2.2.1.1); requestedProtocols = PROTOCOL_SSL | PROTOCOL_HYBRID."""
    cookie = f"Cookie: mstshash={user}\r\n".encode()
    neg = struct.pack("<BBHI", 0x01, 0x00, 8, 0x00000003)
    body = b"\xe0" + b"\x00\x00" + b"\x00\x00" + b"\x00" + cookie + neg
    return tpkt(bytes([len(body)]) + body)


def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("peer closed early")
        data += chunk
    return data


def recv_tpkt(sock):
    head = recv_exact(sock, 4)
    return recv_exact(sock, struct.unpack("!H", head[2:4])[0] - 4)


def rdp_probe(victim):
    with socket.create_connection((victim, 3389), timeout=5) as s:
        s.sendall(rdp_connection_request(RDP_COOKIE_USER))
        reply = recv_tpkt(s)
    if len(reply) < 2 or reply[1] != 0xD0:
        raise RuntimeError("no X.224 Connection Confirm from the RDP responder")


def smb_header(cmd, uid=0, tid=0, mid=1, response=False):
    flags = 0x98 if response else 0x18
    return (b"\xffSMB" + bytes([cmd]) + b"\x00" * 4 + bytes([flags]) + struct.pack("<H", 0x4001)
            + b"\x00" * 12 + struct.pack("<HHHH", tid, 0xFEFF, uid, mid))


def netbios(payload):
    return struct.pack("!I", len(payload)) + payload


def smb_negotiate_request():
    dialects = b"\x02NT LM 0.12\x00"
    return netbios(smb_header(0x72) + b"\x00" + struct.pack("<H", len(dialects)) + dialects)


def smb_session_setup_request():
    """Anonymous (null) Session Setup AndX, non-extended security ([MS-CIFS] 2.2.4.53.1)."""
    words = struct.pack("<BBHHHHIHHII", 0xFF, 0, 0, 4356, 50, 0, 0, 0, 0, 0, 0x000000D4)
    data = b"\x00" + b"\x00" + b"cyberlab\x00" + b"cyberlab\x00"
    return netbios(smb_header(0x73, mid=2) + b"\x0d" + words + struct.pack("<H", len(data)) + data)


def smb_tree_connect_request(victim, uid):
    """Tree Connect AndX to the IPC$ share ([MS-CIFS] 2.2.4.55.1)."""
    words = struct.pack("<BBHHH", 0xFF, 0, 0, 0, 1)
    data = b"\x00" + f"\\\\{victim}\\IPC$".encode() + b"\x00" + b"?????\x00"
    return netbios(smb_header(0x75, uid=uid, mid=3) + b"\x04" + words + struct.pack("<H", len(data)) + data)


def recv_netbios(sock):
    length = struct.unpack("!I", recv_exact(sock, 4))[0] & 0x00FFFFFF
    return recv_exact(sock, length)


def smb_check(reply, cmd):
    if len(reply) < 32 or reply[:4] != b"\xffSMB" or reply[4] != cmd or reply[9] & 0x80 == 0:
        raise RuntimeError(f"no SMB response to command 0x{cmd:02x}")
    if struct.unpack("<I", reply[5:9])[0] != 0:
        raise RuntimeError(f"SMB command 0x{cmd:02x} failed")


def smb_probe(victim):
    with socket.create_connection((victim, 445), timeout=5) as s:
        s.sendall(smb_negotiate_request())
        smb_check(recv_netbios(s), 0x72)
        s.sendall(smb_session_setup_request())
        reply = recv_netbios(s)
        smb_check(reply, 0x73)
        uid = struct.unpack("<H", reply[28:30])[0]
        s.sendall(smb_tree_connect_request(victim, uid))
        smb_check(recv_netbios(s), 0x75)


def scan_ports(victim, ports):
    for i, port in enumerate(ports):
        if i:
            time.sleep(1.0)
        with socket.socket() as s:
            s.settimeout(3)
            try:
                s.connect((victim, port))
            except ConnectionRefusedError:
                pass


def run_internet(mode, victim, name):
    index = INTERNET_SOURCES.index(name)
    done = os.path.join(COORD_DIR, name + ".done")
    try:
        if mode in INTERNET_MODES:
            ports = knob_ports("SCAN_PORTS", (23, 445, 3389))
            time.sleep(STARTUP_SECONDS + 0.7 * index)
            if mode == "rdp":
                rdp_probe(victim)
            elif mode == "smb":
                smb_probe(victim)
            else:
                scan_ports(victim, ports)
            print(f"{name}: {mode} done", flush=True)
        return 0
    except Exception as exc:   # any failure must reach the gating generator, not just this log
        print(f"{name}: FAILED: {exc}", file=sys.stderr, flush=True)
        open(os.path.join(COORD_DIR, name + ".fail"), "w").close()
        return 1
    finally:
        open(done, "w").close()


def wait_for_start(deadline_seconds=60):
    """The start instant the generator published in COORD_DIR/START_FILE (epoch seconds)."""
    path = os.path.join(COORD_DIR, START_FILE)
    deadline = time.time() + deadline_seconds
    while True:
        try:
            with open(path) as fh:
                return float(fh.read().strip())
        except (FileNotFoundError, ValueError):
            pass   # not written yet, or caught mid-write
        if time.time() >= deadline:
            raise RuntimeError(f"no start instant in {path} after {deadline_seconds} s")
        time.sleep(0.05)


def publish_start(lead=START_LEAD_SECONDS):
    """Write the shared start instant atomically (rename) and return it."""
    start = time.time() + lead
    tmp = os.path.join(COORD_DIR, START_FILE + ".tmp")
    with open(tmp, "w") as fh:
        fh.write(f"{start:.6f}\n")
    os.replace(tmp, os.path.join(COORD_DIR, START_FILE))
    return start


def run_home(mode, server, name):
    """A device behind the home NAT router. In tls-retry-reset-nat it behaves as the tls-retry-reset
    workstation (same cited knobs) from the shared start instant; in every other mode it sends nothing."""
    done = os.path.join(COORD_DIR, name + ".done")
    try:
        if mode in HOME_MODES:
            knobs = client_knobs()
            start = wait_for_start()
            time.sleep(max(0.0, start - time.time()))
            tls_retry_reset(server, knobs, label=name)
        return 0
    except Exception as exc:   # any failure must reach the gating generator, not just this log
        print(f"{name}: FAILED: {exc}", file=sys.stderr, flush=True)
        open(os.path.join(COORD_DIR, name + ".fail"), "w").close()
        return 1
    finally:
        open(done, "w").close()


# ---------------------------------------------------------------- real-tool scenarios (issue #77)

def run_tool(argv, accept=(0,), stdin=None, timeout=60):
    """Run a real client; return its stdout. An exit code outside accept fails the scenario."""
    p = subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=timeout)
    if p.returncode not in accept:
        raise RuntimeError(f"{argv[0]} exited {p.returncode}: {(p.stderr or p.stdout).strip()[-300:]}")
    return p.stdout


def dig_lookup(server, name, qtype):
    out = run_tool(["dig", "+tries=1", "+time=3", "@" + server, name, qtype])
    if "status: NOERROR" not in out:
        raise RuntimeError(f"dig {name} {qtype}: no NOERROR answer")
    return [line.split()[-1] for line in out.splitlines()
            if line and not line.startswith(";") and len(line.split()) == 5 and line.split()[3] == qtype]


def dns_cdn(victim, knobs):
    """Resolve every CDN name AAAA then A, and again once the answers' TTL has expired."""
    seen = {name: set() for name in CDN_NAMES}
    for rnd in range(CDN_LOOKUP_ROUNDS):
        if rnd:
            time.sleep(knobs["cdn_ttl"] + 1)
        for name in CDN_NAMES:
            dig_lookup(victim, name, "AAAA")
            addrs = dig_lookup(victim, name, "A")
            if len(addrs) != knobs["cdn_records"]:
                raise RuntimeError(f"{name}: {len(addrs)} A records, expected CDN_RECORDS={knobs['cdn_records']}")
            seen[name].update(addrs)
    for name, addrs in seen.items():
        print(f"generator: {name}: {len(addrs)} distinct addresses over {CDN_LOOKUP_ROUNDS} lookups", flush=True)


def rdp_tls(victim, _knobs):
    """One rdesktop connection by address with TLS security; it stays at the login screen, then closes."""
    run_tool(["timeout", str(RDP_SESSION_SECONDS), "xvfb-run", "-a", "-s", "-screen 0 1024x768x24",
              "rdesktop", "-u", RDP_COOKIE_USER, "-g", "1024x768", "-a", "16", victim],
             accept=(0, 124), stdin="yes\n", timeout=RDP_SESSION_SECONDS + 30)   # 124: timeout closed it
    print(f"generator: rdesktop session to {victim}:3389 closed after {RDP_SESSION_SECONDS} s", flush=True)


def tls_nosni(victim, _knobs):
    """curl opens the appliance UI by address: no server name, self-signed certificate accepted (-k)."""
    for path in APPLIANCE_PATHS:
        code = run_tool(["curl", "-sS", "-k", "-o", "/dev/null", "-w", "%{http_code}",
                         f"https://{victim}:{APPLIANCE_PORT}{path}"])
        if code.strip() != "200":
            raise RuntimeError(f"appliance {path}: HTTP {code.strip()}")


def http_exe_download(victim, _knobs):
    """A browser opens the download page, then fetches the installer and the update it links to."""
    base = ["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}"]
    for h in BROWSER_HEADERS:
        base += ["-H", h]
    page = f"http://{victim}{DOWNLOAD_PAGE}"
    for url, referer in [(page, None)] + [(f"http://{victim}{p}", page) for p in DOWNLOADS]:
        code = run_tool(base + (["-H", "Referer: " + referer] if referer else []) + [url])
        if code.strip() != "200":
            raise RuntimeError(f"GET {url}: HTTP {code.strip()}")


def coordinate(mode, sources=INTERNET_SOURCES, kind="internet source"):
    deadline = time.time() + 120
    while True:
        failed = [n for n in sources if os.path.exists(os.path.join(COORD_DIR, n + ".fail"))]
        if failed:
            print(f"generator: {kind}(s) failed: {', '.join(failed)}", file=sys.stderr, flush=True)
            return 1
        missing = [n for n in sources if not os.path.exists(os.path.join(COORD_DIR, n + ".done"))]
        if not missing:
            print(f"generator: all {kind}s finished ({mode}); the generator sent nothing", flush=True)
            return 0
        if time.time() >= deadline:
            print(f"generator: timed out waiting for {', '.join(missing)}", file=sys.stderr, flush=True)
            return 1
        time.sleep(0.5)


CLIENT_SCENARIOS = {"win-keepalive": win_keepalive, "tls-retry-reset": tls_retry_reset,
                    "browser-cdn-burst": browser_cdn_burst, "dns": dns_lookups,
                    "dns-cdn": dns_cdn, "rdp-tls": rdp_tls, "tls-nosni": tls_nosni,
                    "http-exe-download": http_exe_download}


def run_client(mode, victim):
    try:
        knobs = client_knobs()
    except KnobError as exc:
        print(f"generator: FAILED: {exc}", file=sys.stderr, flush=True)
        return 1
    time.sleep(STARTUP_SECONDS)
    if mode in INTERNET_MODES:
        return coordinate(mode)
    if mode in HOME_MODES:
        try:
            start = publish_start()
        except OSError as exc:
            print(f"generator: FAILED: cannot publish the start instant: {exc}", file=sys.stderr, flush=True)
            return 1
        print(f"generator: home devices start at {start:.3f}", flush=True)
        return coordinate(mode, HOME_DEVICES, "home device")
    try:
        CLIENT_SCENARIOS[mode](victim, knobs)
    except Exception as exc:   # the run gates on this exit code
        print(f"generator: FAILED: {exc}", file=sys.stderr, flush=True)
        return 1
    return 0


# ---------------------------------------------------------------- responders (serve)

def dns_answer(query, answer_ip):
    qid, _flags, qdcount = struct.unpack("!HHH", query[:6])
    if qdcount != 1:
        return None
    end = 12
    while query[end] != 0:
        end += query[end] + 1
    question = query[12:end + 5]
    qtype = struct.unpack("!H", question[-4:-2])[0]
    answers = b""
    if qtype == 1:
        answers = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, DNS_TTL, 4) + socket.inet_aton(answer_ip)
    return struct.pack("!HHHHHH", qid, 0x8180, 1, 1 if answers else 0, 0, 0) + question + answers


def serve_dns(answer_ip):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("0.0.0.0", 53))
        while True:
            query, peer = s.recvfrom(512)
            try:
                reply = dns_answer(query, answer_ip)
            except (IndexError, struct.error):
                continue
            if reply:
                s.sendto(reply, peer)


def smb_negotiate_response():
    words = struct.pack("<HBHHIIIIQhB", 0, 0x03, 50, 1, 16644, 65536, 0, 0x000000D4, 0, 0, 8)
    data = b"\x11\x22\x33\x44\x55\x66\x77\x88" + b"LAB\x00"
    return netbios(smb_header(0x72, response=True) + b"\x11" + words + struct.pack("<H", len(data)) + data)


def smb_session_setup_response(mid):
    words = struct.pack("<BBHH", 0xFF, 0, 0, 1)
    data = b"Unix\x00cyberlab\x00LAB\x00"
    return netbios(smb_header(0x73, uid=0x0800, mid=mid, response=True) + b"\x03" + words
                   + struct.pack("<H", len(data)) + data)


def smb_tree_connect_response(uid, mid):
    words = struct.pack("<BBHH", 0xFF, 0, 0, 0x0001)
    data = b"IPC\x00\x00"
    return netbios(smb_header(0x75, uid=uid, tid=0x0001, mid=mid, response=True) + b"\x03" + words
                   + struct.pack("<H", len(data)) + data)


def smb_session(conn):
    while True:
        req = recv_netbios(conn)
        if len(req) < 32 or req[:4] != b"\xffSMB":
            return
        cmd, uid, mid = req[4], struct.unpack("<H", req[28:30])[0], struct.unpack("<H", req[30:32])[0]
        if cmd == 0x72:
            conn.sendall(smb_negotiate_response())
        elif cmd == 0x73:
            conn.sendall(smb_session_setup_response(mid))
        elif cmd == 0x75:
            conn.sendall(smb_tree_connect_response(uid, mid))
        else:
            return


def rdp_session(conn):
    request = recv_tpkt(conn)
    if len(request) < 2 or request[1] != 0xE0:
        return
    neg = struct.pack("<BBHI", 0x02, 0x00, 8, 0x00000001)   # RDP_NEG_RSP: PROTOCOL_SSL
    body = b"\xd0" + b"\x00\x00" + b"\x12\x34" + b"\x00" + neg
    conn.sendall(tpkt(bytes([len(body)]) + body))
    conn.settimeout(10)
    while conn.recv(4096):
        pass


def serve_tcp(port, handler):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(16)

    def session(conn):
        with conn:
            conn.settimeout(10)
            try:
                handler(conn)
            except (OSError, ConnectionError, struct.error):
                pass   # a scanner that connects and closes ends its session here

    while True:
        conn, _ = srv.accept()
        threading.Thread(target=session, args=(conn,), daemon=True).start()


def serve(answer_ip):
    socket.inet_aton(answer_ip)
    for target, args in ((serve_dns, (answer_ip,)), (serve_tcp, (445, smb_session)), (serve_tcp, (3389, rdp_session))):
        threading.Thread(target=target, args=args, daemon=True).start()
    print(f"responders: DNS udp/53, SMB tcp/445, RDP tcp/3389 (A answers {answer_ip})", flush=True)
    while True:
        time.sleep(3600)


def main(argv):
    if len(argv) == 2 and argv[0] == "serve":
        serve(argv[1])
        return 0
    if len(argv) == 3 and argv[0] == "client" and argv[1] in MODES:
        return run_client(argv[1], argv[2])
    if len(argv) == 4 and argv[0] == "internet" and argv[1] in MODES and argv[3] in INTERNET_SOURCES:
        return run_internet(argv[1], argv[2], argv[3])
    if len(argv) == 4 and argv[0] == "home" and argv[1] in MODES and argv[3] in HOME_DEVICES:
        return run_home(argv[1], argv[2], argv[3])
    print(USAGE, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
