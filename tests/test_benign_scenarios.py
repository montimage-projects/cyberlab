"""Static and unit checks for the benign-noise scenario library (issue #53).

Run from the repo root: python3 -m unittest discover -s tests
These tests never send traffic or start Docker: the live traces are produced by cyberlab run.
"""
import importlib.util
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILL = os.path.join(ROOT, "skills", "cyberlab")
LAB = os.path.join(SKILL, "assets", "labs", "benign-noise")
SCRIPTS = os.path.join(SKILL, "scripts")
POLICY = os.path.join(SCRIPTS, "lab_policy.py")
INHIBIT = "com.docker.network.bridge.inhibit_ipv4"
SUBNET = "198.51.100.160/27"
HOME_NET = ipaddress.ip_network("198.51.100.160/28")
INTERNET = ipaddress.ip_network("198.51.100.176/28")
VICTIM, WORKSTATION = "198.51.100.162", "198.51.100.163"
SOURCES = {"internet-1": "198.51.100.177", "internet-2": "198.51.100.178", "internet-3": "198.51.100.179"}
FIRST_PASS = ("win-keepalive", "tls-retry-reset", "browser-cdn-burst", "dns", "rdp", "smb", "internet-scan",
              "tls-retry-reset-nat")
REAL_TOOL = ("dns-cdn", "rdp-tls", "tls-nosni", "http-exe-download")
MODES = FIRST_PASS + REAL_TOOL
HOME_LAN = ipaddress.ip_network("198.51.100.224/28")
ROUTER_WAN, ROUTER_HOME = "198.51.100.180", "198.51.100.225"
HOME = {"home-%d" % i: "198.51.100.%d" % (225 + i) for i in range(1, 6)}
RUNNER_VARS = {"MODE", "PCAP", "CYBERLAB_TOOLS"}
sys.path.insert(0, SCRIPTS)
import trace_doc

spec = importlib.util.spec_from_file_location("benign_noise_issue53", os.path.join(LAB, "benign_noise.py"))
noise = importlib.util.module_from_spec(spec)
spec.loader.exec_module(noise)


def read(name, base=LAB):
    with open(os.path.join(base, name), encoding="utf-8") as fh:
        return fh.read()


def expectations():
    return json.loads(read("expect.json"))["traces"]


def compose_defaults():
    """{knob: default} for every ${KNOB:-default} the compose file reads, runner variables aside."""
    found = dict(re.findall(r"\$\{([A-Z_]+):-([^}]*)\}", read("docker-compose.yml")))
    return {k: v for k, v in found.items() if k not in RUNNER_VARS}


def knob_table():
    """{knob: (default, source)} from the knob table in mechanism.md."""
    rows = {}
    for line in read("mechanism.md").splitlines():
        m = re.match(r"\|\s*`([A-Z_]+)`\s*\|\s*([^|]+?)\s*\|\s*[^|]+\|\s*(.+)\|\s*$", line)
        if m:
            rows[m.group(1)] = (m.group(2), m.group(3))
    return rows


def resolved_compose(mode):
    """A hand-built docker compose config --format json for this lab with MODE=PCAP=<mode>."""
    name = "cyberlab-benign-noise"
    bind = lambda src, tgt: {"type": "bind", "source": os.path.join(LAB, src), "target": tgt,
                             "read_only": True, "bind": {"create_host_path": True}}
    coord = {"type": "volume", "source": "coord", "target": "/coord", "volume": {}}
    net = lambda ip: {"lab": {"ipv4_address": ip}}
    started = {"condition": "service_started"}
    healthy = {"condition": "service_healthy"}
    defaults = compose_defaults()
    first = {"profiles": list(FIRST_PASS)}
    optional = lambda cond: dict(cond, required=False)
    services = {
        "victim": {"image": "nginx:1.27-alpine", "networks": net(VICTIM),
                   "volumes": [bind("nginx.conf", "/etc/nginx/conf.d/default.conf")]},
        "responders": {"image": "python:3.12-slim", "network_mode": "service:victim", **first,
                       "depends_on": {"victim": started},
                       "volumes": [bind("benign_noise.py", "/lab/benign_noise.py")],
                       "command": ["python", "/lab/benign_noise.py", "serve", VICTIM],
                       "healthcheck": {"test": ["CMD", "python", "-c", "pass"], "interval": "1s", "retries": 30}},
        "capture": {"image": "cyberlab/tools:local", "network_mode": "service:victim",
                    "command": ["tcpdump", "-Z", "root", "-i", "eth0", "-B", "32768", "--immediate-mode", "-U",
                                "-w", "/cap/%s.pcap" % mode, "tcp", "or", "udp", "port", "53", "or", "icmp"]},
        "generator": {"build": {"context": os.path.join(LAB, "generator-image"), "dockerfile": "Dockerfile"},
                      "networks": net(WORKSTATION), "cap_add": ["NET_RAW"],
                      "depends_on": {"victim": started, "capture": healthy, "responders": optional(healthy),
                                     "router": optional(healthy), "servers": optional(healthy)},
                      "environment": ["%s=%s" % (k, defaults[k]) for k in
                                      ("KEEPALIVE_SECONDS", "POOL_CONNECTIONS", "PAGE_REQUESTS",
                                       "SYN_RETRIES", "SYN_RETRY_SECONDS", "CDN_TTL", "CDN_RECORDS")],
                      "volumes": [bind("benign_noise.py", "/lab/benign_noise.py"), coord],
                      "command": ["python", "/lab/benign_noise.py", "client", mode, VICTIM]},
    }
    services["servers"] = {"build": {"context": os.path.join(LAB, "servers-image"), "dockerfile": "Dockerfile"},
                           "profiles": ["dns-cdn", "rdp-tls", "tls-nosni"], "network_mode": "service:victim",
                           "depends_on": {"victim": started},
                           "environment": ["CDN_TTL=" + defaults["CDN_TTL"], "CDN_RECORDS=" + defaults["CDN_RECORDS"]],
                           "command": ["sh", "/lab/servers.sh", mode],
                           "healthcheck": {"test": ["CMD", "test", "-f", "/tmp/servers-ready"], "interval": "1s",
                                           "retries": 60}}
    for source, ip in SOURCES.items():
        services[source] = {"image": "python:3.12-slim", "networks": net(ip), **first,
                            "depends_on": {"victim": started, "capture": healthy, "responders": healthy},
                            "environment": ["SCAN_PORTS=" + defaults["SCAN_PORTS"]],
                            "volumes": [bind("benign_noise.py", "/lab/benign_noise.py"), coord],
                            "command": ["python", "/lab/benign_noise.py", "internet", mode, VICTIM, source]}
    services["router"] = {"build": {"context": os.path.join(LAB, "router-image"), "dockerfile": "Dockerfile"},
                          **first, "init": True, "cap_add": ["NET_ADMIN"],
                          "networks": {"lab": {"ipv4_address": ROUTER_WAN}, "home": {"ipv4_address": ROUTER_HOME}},
                          "environment": ["SERVER_ALIAS=" + ROUTER_HOME, "WAN_ADDR=" + ROUTER_WAN,
                                          "VICTIM=" + VICTIM, "SERVER_PORT=443"],
                          "volumes": [bind("router.sh", "/lab/router.sh")],
                          "command": ["sh", "/lab/router.sh"],
                          "healthcheck": {"test": ["CMD", "test", "-f", "/tmp/nat-ready"], "interval": "1s",
                                          "retries": 30}}
    for device, ip in HOME.items():
        services[device] = {"image": "python:3.12-slim", "networks": {"home": {"ipv4_address": ip}}, **first,
                            "depends_on": {"router": healthy, "capture": healthy, "responders": healthy},
                            "environment": ["%s=%s" % (k, defaults[k]) for k in
                                            ("POOL_CONNECTIONS", "SYN_RETRIES", "SYN_RETRY_SECONDS")],
                            "volumes": [bind("benign_noise.py", "/lab/benign_noise.py"), coord],
                            "command": ["python", "/lab/benign_noise.py", "home", mode, ROUTER_HOME, device]}
    # docker compose config with COMPOSE_PROFILES=<mode> keeps only the services enabled in that mode
    services = {k: v for k, v in services.items() if "profiles" not in v or mode in v["profiles"]}
    for svc in services.values():
        svc["depends_on"] = {k: v for k, v in svc.get("depends_on", {}).items() if k in services} or None
        if svc["depends_on"] is None:
            del svc["depends_on"]
    internal = lambda subnet: {"driver": "bridge", "internal": True, "driver_opts": {INHIBIT: "true"},
                               "ipam": {"config": [{"subnet": subnet}]}}
    return {"name": name,
            "networks": {"lab": dict(internal(SUBNET), name=name + "_lab"),
                         "home": dict(internal(str(HOME_LAN)), name=name + "_home")},
            "volumes": {"coord": {"name": name + "_coord"}},
            "services": services}


def run_policy(cfg):
    return subprocess.run([sys.executable, POLICY, "--lab-dir", LAB, "--runner", "--tools-image",
                           "cyberlab/tools:local"], input=json.dumps(cfg), capture_output=True, text=True)


def find(trace, needle, **keys):
    """The one expectation of a trace whose filter contains needle and whose keys match."""
    hits = [e for e in expectations()[trace]
            if needle in e["filter"] and all(e.get(k) == v for k, v in keys.items())]
    if len(hits) != 1:
        raise AssertionError("%d expectations in %s match %r %r" % (len(hits), trace, needle, keys))
    return hits[0]


class IsolationPolicy(unittest.TestCase):
    """Q1: the resolved compose passes the isolation policy for every mode."""

    def test_every_mode_passes_the_isolation_policy(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                p = run_policy(resolved_compose(mode))
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertIn("RESULT PASS isolation policy", p.stdout)

    def test_the_policy_rejects_a_responder_outside_the_lab(self):
        cfg = resolved_compose("dns")
        cfg["services"]["responders"]["network_mode"] = "host"
        p = run_policy(cfg)
        self.assertEqual(p.returncode, 2)
        self.assertIn("FAIL service responders", p.stdout)

    def test_compose_stays_internal_and_has_the_runner_contract(self):
        compose = read("docker-compose.yml")
        self.assertTrue(compose.startswith("# summary: "))
        self.assertIn("name: cyberlab-benign-noise", compose)
        self.assertIn("internal: true", compose)
        self.assertIn(INHIBIT + ': "true"', compose)
        self.assertIn("subnet: " + SUBNET, compose)
        for forbidden in ("ports:", "privileged:", "network_mode: host", "sysctls:", "mac_address"):
            self.assertNotIn(forbidden, compose)
        self.assertEqual(compose.count('network_mode: "service:victim"'), 3)   # capture, responders, servers
        self.assertIn("cap_add: [NET_RAW]", compose)


class Topology(unittest.TestCase):
    def test_home_net_and_internet_sources_are_pinned_apart(self):
        compose = read("docker-compose.yml")
        for ip in (VICTIM, WORKSTATION):
            self.assertIn("ipv4_address: " + ip, compose)
            self.assertIn(ipaddress.ip_address(ip), HOME_NET)
        for source, ip in SOURCES.items():
            self.assertIn("  %s:" % source, compose.splitlines())
            self.assertIn("ipv4_address: " + ip, compose)
            self.assertIn(ipaddress.ip_address(ip), INTERNET)
        self.assertEqual(tuple(SOURCES), noise.INTERNET_SOURCES)

    def test_home_devices_sit_behind_the_router_on_their_own_lan(self):
        compose = read("docker-compose.yml")
        self.assertIn("subnet: %s" % HOME_LAN, compose)
        self.assertIn(ipaddress.ip_address(ROUTER_WAN), INTERNET)
        self.assertIn(ipaddress.ip_address(ROUTER_HOME), HOME_LAN)
        for device, ip in HOME.items():
            self.assertIn("  %s:" % device, compose.splitlines())
            self.assertIn("home: { ipv4_address: %s }" % ip, compose)
            self.assertIn(ipaddress.ip_address(ip), HOME_LAN)
            self.assertIn("home ${MODE:-win-keepalive} %s %s" % (ROUTER_HOME, device), compose)
        self.assertEqual(tuple(HOME), noise.HOME_DEVICES)
        self.assertEqual(compose.count("cap_add: [NET_ADMIN]"), 1)   # the router only

    def test_router_installs_dnat_and_masquerade_only(self):
        env = dict(os.environ, SERVER_ALIAS=ROUTER_HOME, WAN_ADDR=ROUTER_WAN, VICTIM=VICTIM, SERVER_PORT="443")
        p = subprocess.run(["sh", os.path.join(LAB, "router.sh"), "--dry-run"], env=env,
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.splitlines(), [
            "iptables -t nat -A PREROUTING -i <home-if> -d %s -p tcp --dport 443 -j DNAT --to-destination %s:443"
            % (ROUTER_HOME, VICTIM),
            "iptables -t nat -A POSTROUTING -o <wan-if> -j MASQUERADE"])

    def test_router_fails_closed_on_a_bad_value(self):
        base = dict(os.environ, SERVER_ALIAS=ROUTER_HOME, WAN_ADDR=ROUTER_WAN, VICTIM=VICTIM, SERVER_PORT="443")
        for key, value in (("VICTIM", ""), ("WAN_ADDR", "198.51.100"), ("SERVER_PORT", "70000"),
                           ("SERVER_ALIAS", "a.b.c.d")):
            with self.subTest(key=key, value=value):
                p = subprocess.run(["sh", os.path.join(LAB, "router.sh"), "--dry-run"],
                                   env=dict(base, **{key: value}), capture_output=True, text=True)
                self.assertEqual(p.returncode, 2)
                self.assertEqual(p.stdout, "")
        with tempfile.NamedTemporaryFile("w", suffix=".fwd") as fwd:
            fwd.write("0\n")
            fwd.flush()
            p = subprocess.run(["sh", os.path.join(LAB, "router.sh")], env=dict(base, IP_FORWARD_FILE=fwd.name),
                               capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)
        self.assertIn("ip_forward", p.stderr)

    def test_every_trace_has_the_subnet_guard(self):
        for trace in expectations():
            with self.subTest(trace=trace):
                self.assertEqual(find(trace, "!(ip.src==%s)" % SUBNET)["max"], 0)


class Modes(unittest.TestCase):
    def test_at_least_six_scenarios_each_with_expectations(self):
        traces = expectations()
        self.assertGreaterEqual(len(traces), 6)
        self.assertEqual(sorted(traces), sorted(m + ".pcap" for m in MODES))
        self.assertEqual(sorted(noise.MODES), sorted(MODES))

    def test_every_trace_proves_its_behaviour_with_a_positive_minimum(self):
        for trace, exps in expectations().items():
            with self.subTest(trace=trace):
                self.assertTrue(any(e.get("min", 1) >= 1 and "max" not in e for e in exps))
                self.assertTrue(all(e.get("claim") for e in exps))

    def test_unknown_mode_role_or_source_exits_2(self):
        with mock.patch("sys.stderr"):
            self.assertEqual(noise.main(["client", "attack", VICTIM]), 2)
            self.assertEqual(noise.main(["internet", "dns", VICTIM, "internet-9"]), 2)
            self.assertEqual(noise.main(["bogus"]), 2)
            self.assertEqual(noise.main([]), 2)

    def test_summary_and_run_lines_list_every_mode(self):
        run_line = read("docker-compose.yml").splitlines()[1]
        for mode in MODES:
            self.assertIn(mode, run_line)


class KnobCitations(unittest.TestCase):
    """Q2 (citation half): every compose knob has a cited row in mechanism.md, none from the dataset."""

    def test_every_compose_knob_has_a_cited_row_with_the_same_default(self):
        defaults, table = compose_defaults(), knob_table()
        self.assertTrue(defaults)
        for knob, default in defaults.items():
            with self.subTest(knob=knob):
                self.assertIn(knob, table, "no row for %s in mechanism.md's knob table" % knob)
                cited_default, source = table[knob]
                self.assertEqual(cited_default, default)
                self.assertRegex(source, r"\]\(https://[^)]+\)")

    def test_no_stale_rows_and_no_dataset_sources(self):
        defaults, table = compose_defaults(), knob_table()
        self.assertEqual(sorted(table), sorted(defaults))
        for knob, (_default, source) in table.items():
            with self.subTest(knob=knob):
                self.assertNotRegex(source, r"US26|CIC-IDS|attack-us26|fp/README")

    def test_script_defaults_equal_the_compose_defaults(self):
        defaults = compose_defaults()
        with mock.patch.dict(os.environ, {}, clear=True):
            knobs = noise.client_knobs()
            ports = noise.knob_ports("SCAN_PORTS", (23, 445, 3389))
        self.assertEqual(knobs, {"keepalive_seconds": int(defaults["KEEPALIVE_SECONDS"]),
                                 "pool": int(defaults["POOL_CONNECTIONS"]),
                                 "page_requests": int(defaults["PAGE_REQUESTS"]),
                                 "syn_retries": int(defaults["SYN_RETRIES"]),
                                 "syn_retry_seconds": int(defaults["SYN_RETRY_SECONDS"]),
                                 "cdn_ttl": int(defaults["CDN_TTL"]),
                                 "cdn_records": int(defaults["CDN_RECORDS"])})
        self.assertEqual(",".join(map(str, ports)), defaults["SCAN_PORTS"])


class KnobCoupling(unittest.TestCase):
    """Each expectation threshold is arithmetic on the cited compose defaults, not a rule threshold."""

    @classmethod
    def setUpClass(cls):
        d = compose_defaults()
        cls.pool = int(d["POOL_CONNECTIONS"])
        cls.attempts = 1 + int(d["SYN_RETRIES"])
        cls.page = int(d["PAGE_REQUESTS"])
        cls.idle = int(d["KEEPALIVE_SECONDS"])
        cls.ports = len(d["SCAN_PORTS"].split(","))

    def test_keepalive_counts_follow_the_pool_and_the_idle_time(self):
        probe = "tcp.analysis.keep_alive && tcp.len==1 && tcp.payload==00"
        self.assertEqual(find("win-keepalive.pcap", probe, min=self.pool, max=None, window=None, distinct=None)["min"],
                         self.pool)
        self.assertEqual(find("win-keepalive.pcap", probe, distinct="tcp.stream")["min"], self.pool)
        self.assertEqual(find("win-keepalive.pcap", probe, window=2)["min"], self.pool)
        self.assertEqual(find("win-keepalive.pcap", "keep_alive_ack")["min"], self.pool)
        early = find("win-keepalive.pcap", "frame.time_relative <")
        self.assertEqual(early["max"], 0)
        self.assertEqual(int(re.search(r"frame.time_relative < (\d+)", early["filter"]).group(1)), self.idle - 1)
        self.assertEqual(find("win-keepalive.pcap", "tcp.len==0")["max"], 0)

    def test_retry_reset_counts_follow_pool_and_retries(self):
        syn = "tcp.dstport==443"
        total = self.pool * self.attempts
        self.assertEqual(find("tls-retry-reset.pcap", syn, per=None, distinct=None)["min"], total)
        per = find("tls-retry-reset.pcap", syn, per="tcp.srcport")
        self.assertEqual((per["min"], per["max"]), (self.attempts, self.attempts))
        self.assertEqual(find("tls-retry-reset.pcap", syn, distinct="tcp.srcport")["min"], self.pool)
        self.assertEqual(find("tls-retry-reset.pcap", "tcp.seq_raw==0")["min"], total)

    def test_page_load_counts_follow_pool_and_page_size(self):
        syn = find("browser-cdn-burst.pcap", "tcp.flags.syn==1")
        self.assertEqual((syn["min"], syn["max"]), (self.pool, self.pool))
        self.assertEqual(find("browser-cdn-burst.pcap", "http.request", distinct=None)["min"], self.page)
        streams = find("browser-cdn-burst.pcap", "http.request", distinct="tcp.stream")
        self.assertEqual((streams["min"], streams["max"]), (self.pool, self.pool))
        self.assertEqual(find("browser-cdn-burst.pcap", "http.response.code==200")["min"], self.page)

    def test_scan_counts_follow_sources_and_ports(self):
        scan = "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.src==198.51.100.176/28"
        self.assertEqual(find("internet-scan.pcap", scan, per=None, distinct=None)["min"], len(SOURCES) * self.ports)
        per = find("internet-scan.pcap", scan, per="ip.src")
        self.assertEqual((per["min"], per["max"]), (self.ports, self.ports))
        self.assertEqual(find("internet-scan.pcap", scan, distinct="ip.src")["min"], len(SOURCES))
        self.assertEqual(find("internet-scan.pcap", scan, distinct="tcp.dstport")["min"], self.ports)

    def test_nat_counts_follow_devices_pool_and_retries(self):
        devices, trace = len(HOME), "tls-retry-reset-nat.pcap"
        total = devices * self.pool * self.attempts
        syn = "ip.src==%s && tcp.dstport==443" % ROUTER_WAN
        self.assertEqual(find(trace, syn, per=None, distinct=None)["min"], total)
        per = find(trace, syn, per="tcp.srcport")
        self.assertEqual((per["min"], per["max"]), (self.attempts, self.attempts))
        self.assertEqual(find(trace, syn, distinct="tcp.srcport")["min"], devices * self.pool)
        self.assertEqual(find(trace, "tcp.dstport==443", distinct="ip.src")["max"], 1)
        rst = "tcp.seq_raw==0"
        self.assertEqual(find(trace, rst, window=None)["min"], total)
        self.assertEqual(find(trace, rst, window=1)["min"], devices * self.pool)

    def test_dns_counts_follow_the_name_list(self):
        names = len(noise.DNS_NAMES)
        self.assertEqual(find("dns.pcap", "udp.dstport==53")["min"], 2 * names)
        self.assertEqual(find("dns.pcap", "dns.qry.type==28")["min"], names)
        self.assertEqual(find("dns.pcap", "dns.qry.type==1")["min"], names)
        self.assertEqual(find("dns.pcap", "dns.flags.response==0", distinct="dns.qry.name")["min"], names)

    def test_no_expectation_mixes_per_with_window_or_distinct(self):
        for trace, exps in expectations().items():
            for e in exps:
                with self.subTest(trace=trace, filter=e["filter"]):
                    self.assertFalse("per" in e and ("window" in e or "distinct" in e))


class Knobs(unittest.TestCase):
    def test_bad_knobs_raise_instead_of_defaulting(self):
        bad = [("KEEPALIVE_SECONDS", "soon"), ("KEEPALIVE_SECONDS", "0"), ("KEEPALIVE_SECONDS", "61"),
               ("POOL_CONNECTIONS", "6.5"), ("POOL_CONNECTIONS", "0"), ("PAGE_REQUESTS", ""),
               ("SYN_RETRIES", "-1"), ("SYN_RETRY_SECONDS", "31")]
        for key, value in bad:
            with self.subTest(knob=key, value=value), mock.patch.dict(os.environ, {key: value}, clear=True):
                with self.assertRaises(noise.KnobError):
                    noise.client_knobs()

    def test_boundary_knobs_are_accepted(self):
        good = {"KEEPALIVE_SECONDS": "60", "POOL_CONNECTIONS": "1", "SYN_RETRIES": "0", "SYN_RETRY_SECONDS": "30"}
        with mock.patch.dict(os.environ, good, clear=True):
            knobs = noise.client_knobs()
        self.assertEqual((knobs["keepalive_seconds"], knobs["pool"], knobs["syn_retries"],
                          knobs["syn_retry_seconds"]), (60, 1, 0, 30))

    def test_scan_ports_parse_and_reject(self):
        with mock.patch.dict(os.environ, {"SCAN_PORTS": "22,80"}, clear=True):
            self.assertEqual(noise.knob_ports("SCAN_PORTS", (1,)), (22, 80))
        for value in ("", "23,23", "0", "70000", "telnet"):
            with self.subTest(value=value), mock.patch.dict(os.environ, {"SCAN_PORTS": value}, clear=True):
                with self.assertRaises(noise.KnobError):
                    noise.knob_ports("SCAN_PORTS", (23,))

    def test_a_bad_knob_fails_the_generator_before_any_traffic(self):
        with mock.patch.dict(os.environ, {"POOL_CONNECTIONS": "many"}, clear=True), \
                mock.patch.object(noise.time, "sleep") as sleep, mock.patch("sys.stderr"), \
                mock.patch.dict(noise.CLIENT_SCENARIOS, {"win-keepalive": mock.Mock()}) as scenarios:
            self.assertEqual(noise.run_client("win-keepalive", VICTIM), 1)
            scenarios["win-keepalive"].assert_not_called()
        sleep.assert_not_called()


class KeepAliveProbe(unittest.TestCase):
    """RFC 1122 4.2.3.6: SEG.SEQ = SND.NXT-1 with one garbage octet; built from the connection's state."""

    STATE = {"src": WORKSTATION, "dst": VICTIM, "snd_nxt": 1000, "rcv_nxt": 5000, "window": 502,
             "options": b"\x01\x01\x08\x0a\x00\x00\x00\x07\x00\x00\x00\x09"}

    def packet(self, **over):
        return noise.keepalive_packet(dict(self.STATE, **over), 40000, 80)

    def test_probe_repeats_the_last_acknowledged_byte(self):
        seg = noise.parse_tcp(b"\x00" * 12 + b"\x08\x00" + self.packet())
        src, dst, sport, dport, seq, ack, flags, window, options, plen = seg
        self.assertEqual((src, dst, sport, dport), (WORKSTATION, VICTIM, 40000, 80))
        self.assertEqual(seq, 999)
        self.assertEqual(ack, 5000)
        self.assertEqual(flags, 0x10)   # ACK only, no PSH
        self.assertEqual((window, options, plen), (502, self.STATE["options"], 1))
        self.assertEqual(self.packet()[-1:], b"\x00")

    def test_sequence_wraps_at_zero(self):
        seg = noise.parse_tcp(b"\x00" * 12 + b"\x08\x00" + self.packet(snd_nxt=0))
        self.assertEqual(seg[4], 0xFFFFFFFF)

    def test_tcp_checksum_verifies(self):
        pkt = self.packet()
        ip, tcp = pkt[:20], pkt[20:]
        pseudo = ip[12:20] + struct.pack("!BBH", 0, 6, len(tcp))
        self.assertEqual(noise.checksum(pseudo + tcp), 0)
        self.assertEqual(struct.unpack("!H", ip[2:4])[0], len(pkt))

    def test_parse_ignores_non_tcp_frames(self):
        self.assertIsNone(noise.parse_tcp(b"\x00" * 12 + b"\x86\xdd" + b"\x00" * 60))
        udp = bytearray(self.packet())
        udp[9] = 17
        self.assertIsNone(noise.parse_tcp(b"\x00" * 12 + b"\x08\x00" + bytes(udp)))


class Protocols(unittest.TestCase):
    def test_dns_answers_a_with_the_address_and_aaaa_with_nodata(self):
        a = noise.dns_answer(noise.dns_query(0x1234, "www.example.invalid", 1), VICTIM)
        self.assertEqual(struct.unpack("!HHHH", a[:8]), (0x1234, 0x8180, 1, 1))
        self.assertEqual(a[-4:], socket.inet_aton(VICTIM))
        self.assertEqual(struct.unpack("!I", a[-10:-6])[0], noise.DNS_TTL)
        aaaa = noise.dns_answer(noise.dns_query(7, "cdn.example.invalid", 28), VICTIM)
        self.assertEqual(struct.unpack("!HHHH", aaaa[:8]), (7, 0x8180, 1, 0))

    def test_dns_names_are_under_invalid(self):
        for name in noise.DNS_NAMES:
            self.assertTrue(name.endswith(".invalid"), name)

    def test_rdp_request_is_an_x224_cr_with_cookie_and_negotiation(self):
        pkt = noise.rdp_connection_request("Administrator")
        self.assertEqual(pkt[0], 3)
        self.assertEqual(struct.unpack("!H", pkt[2:4])[0], len(pkt))
        self.assertEqual(pkt[4], len(pkt) - 5)          # X.224 length indicator
        self.assertEqual(pkt[5], 0xE0)                  # Connection Request
        self.assertIn(b"Cookie: mstshash=Administrator\r\n", pkt)
        self.assertEqual(pkt[-8:], struct.pack("<BBHI", 1, 0, 8, 3))   # RDP_NEG_REQ, SSL | HYBRID

    def test_smb_requests_are_set_up_only(self):
        reqs = [noise.smb_negotiate_request(), noise.smb_session_setup_request(),
                noise.smb_tree_connect_request(VICTIM, 0x0800)]
        self.assertEqual([r[8] for r in reqs], [0x72, 0x73, 0x75])
        for r in reqs:
            self.assertEqual(struct.unpack("!I", r[:4])[0], len(r) - 4)
            self.assertEqual(r[4:8], b"\xffSMB")
        self.assertIn(b"NT LM 0.12", reqs[0])
        self.assertIn(b"\\\\" + VICTIM.encode() + b"\\IPC$\x00", reqs[2])

    def test_smb_responder_answers_each_request_kind(self):
        noise.smb_check(noise.smb_negotiate_response()[4:], 0x72)
        noise.smb_check(noise.smb_session_setup_response(2)[4:], 0x73)
        noise.smb_check(noise.smb_tree_connect_response(0x0800, 3)[4:], 0x75)
        with self.assertRaises(RuntimeError):
            noise.smb_check(noise.smb_negotiate_request()[4:], 0x72)   # a request is no response


class Coordination(unittest.TestCase):
    def test_internet_source_idles_in_client_modes_and_signals_done(self):
        with tempfile.TemporaryDirectory() as coord, mock.patch.object(noise, "COORD_DIR", coord), \
                mock.patch.object(noise.time, "sleep"), mock.patch.object(noise, "rdp_probe") as probe:
            self.assertEqual(noise.run_internet("dns", VICTIM, "internet-2"), 0)
            probe.assert_not_called()
            self.assertTrue(os.path.exists(os.path.join(coord, "internet-2.done")))
            self.assertFalse(os.path.exists(os.path.join(coord, "internet-2.fail")))

    def test_internet_failure_writes_fail_and_done(self):
        with tempfile.TemporaryDirectory() as coord, mock.patch.object(noise, "COORD_DIR", coord), \
                mock.patch.object(noise.time, "sleep"), mock.patch("sys.stderr"), \
                mock.patch.object(noise, "smb_probe", side_effect=ConnectionError("reset")):
            self.assertEqual(noise.run_internet("smb", VICTIM, "internet-1"), 1)
            self.assertTrue(os.path.exists(os.path.join(coord, "internet-1.done")))
            self.assertTrue(os.path.exists(os.path.join(coord, "internet-1.fail")))

    def test_generator_waits_for_every_source_and_sends_nothing(self):
        with tempfile.TemporaryDirectory() as coord, mock.patch.object(noise, "COORD_DIR", coord), \
                mock.patch.object(noise.time, "sleep"), mock.patch("sys.stdout"):
            for source in SOURCES:
                open(os.path.join(coord, source + ".done"), "w").close()
            self.assertEqual(noise.run_client("rdp", VICTIM), 0)

    def test_generator_fails_on_a_failure_marker(self):
        with tempfile.TemporaryDirectory() as coord, mock.patch.object(noise, "COORD_DIR", coord), \
                mock.patch.object(noise.time, "sleep"), mock.patch("sys.stderr"):
            open(os.path.join(coord, "internet-3.fail"), "w").close()
            self.assertEqual(noise.coordinate("internet-scan"), 1)

    def test_home_device_idles_in_other_modes_and_signals_done(self):
        with tempfile.TemporaryDirectory() as coord, mock.patch.object(noise, "COORD_DIR", coord), \
                mock.patch.object(noise, "tls_retry_reset") as retry:
            for mode in MODES:
                if mode not in noise.HOME_MODES:
                    self.assertEqual(noise.run_home(mode, ROUTER_HOME, "home-4"), 0)
            retry.assert_not_called()
            self.assertTrue(os.path.exists(os.path.join(coord, "home-4.done")))
            self.assertFalse(os.path.exists(os.path.join(coord, "home-4.fail")))

    def test_home_device_waits_for_the_shared_start_then_retries(self):
        with tempfile.TemporaryDirectory() as coord, mock.patch.object(noise, "COORD_DIR", coord), \
                mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(noise.time, "sleep") as sleep, \
                mock.patch.object(noise.time, "time", return_value=1000.0), \
                mock.patch.object(noise, "tls_retry_reset") as retry:
            with open(os.path.join(coord, noise.START_FILE), "w") as fh:
                fh.write("1002.5\n")
            self.assertEqual(noise.run_home("tls-retry-reset-nat", ROUTER_HOME, "home-2"), 0)
            sleep.assert_called_once_with(2.5)
            retry.assert_called_once_with(ROUTER_HOME, noise.client_knobs(), label="home-2")
            self.assertTrue(os.path.exists(os.path.join(coord, "home-2.done")))

    def test_home_failure_writes_fail_and_done(self):
        with tempfile.TemporaryDirectory() as coord, mock.patch.object(noise, "COORD_DIR", coord), \
                mock.patch.object(noise.time, "sleep"), mock.patch("sys.stderr"), \
                mock.patch.object(noise, "wait_for_start", return_value=0.0), \
                mock.patch.object(noise, "tls_retry_reset", side_effect=RuntimeError("port 443 accepted")):
            self.assertEqual(noise.run_home("tls-retry-reset-nat", ROUTER_HOME, "home-5"), 1)
            self.assertTrue(os.path.exists(os.path.join(coord, "home-5.done")))
            self.assertTrue(os.path.exists(os.path.join(coord, "home-5.fail")))

    def test_missing_start_instant_times_out(self):
        with tempfile.TemporaryDirectory() as coord, mock.patch.object(noise, "COORD_DIR", coord), \
                mock.patch.object(noise.time, "sleep"), mock.patch.object(noise.time, "time", side_effect=[0.0, 61.0]):
            with self.assertRaises(RuntimeError):
                noise.wait_for_start()

    def test_generator_publishes_one_start_and_waits_for_every_home_device(self):
        with tempfile.TemporaryDirectory() as coord, mock.patch.object(noise, "COORD_DIR", coord), \
                mock.patch.object(noise.time, "sleep"), mock.patch("sys.stdout"):
            for device in HOME:
                open(os.path.join(coord, device + ".done"), "w").close()
            self.assertEqual(noise.run_client("tls-retry-reset-nat", VICTIM), 0)
            start = noise.wait_for_start()
            self.assertFalse(os.path.exists(os.path.join(coord, noise.START_FILE + ".tmp")))
        self.assertGreater(start, 0)

    def test_generator_fails_on_a_home_failure_marker(self):
        with tempfile.TemporaryDirectory() as coord, mock.patch.object(noise, "COORD_DIR", coord), \
                mock.patch.object(noise.time, "sleep"), mock.patch("sys.stderr"), mock.patch("sys.stdout"):
            open(os.path.join(coord, "home-3.fail"), "w").close()
            self.assertEqual(noise.run_client("tls-retry-reset-nat", VICTIM), 1)

    def test_generator_times_out_on_a_missing_source(self):
        with tempfile.TemporaryDirectory() as coord, mock.patch.object(noise, "COORD_DIR", coord), \
                mock.patch.object(noise.time, "sleep"), mock.patch("sys.stderr"), \
                mock.patch.object(noise.time, "time", side_effect=[0.0, 5000.0]):
            self.assertEqual(noise.coordinate("smb"), 1)


class MechanismAndMission(unittest.TestCase):
    def test_every_trace_has_a_mission_line_and_a_mechanism_section_with_roles(self):
        mission = read("mission.md")
        mech = trace_doc.read_mechanism(LAB)
        for mode in MODES:
            trace = mode + ".pcap"
            with self.subTest(trace=trace):
                self.assertIn("- Traces: %s — benign:" % trace, mission)
                roles = mech["roles"].get(trace, [])
                clients = [t for r, t in roles if r == "Client"]
                expected = (list(SOURCES) if mode in noise.INTERNET_MODES
                            else [ROUTER_WAN] if mode in noise.HOME_MODES else ["generator"])
                self.assertEqual(clients, expected)
                self.assertIn(("Server", "victim"), roles)

    def test_traces_lines_never_say_fires(self):
        for line in read("mission.md").splitlines():
            if line.startswith("- Traces:"):
                self.assertNotRegex(line, r"\bfires\b")   # trace_doc would label the clients attackers

    def test_mermaid_blocks_pass_the_repo_lint(self):
        mech = trace_doc.read_mechanism(LAB)
        self.assertGreaterEqual(len(mech["blocks"]), len(MODES) + 1)
        for _section, lines in mech["blocks"]:
            self.assertEqual(trace_doc.mermaid_lint(lines), [])

    def test_mission_states_the_invariant_and_post_hoc(self):
        mission = read("mission.md")
        self.assertIn("never tuned on the US26/CIC-IDS2018 evaluation captures", mission)
        self.assertIn("post-hoc", mission)
        self.assertRegex(mission, r"(?m)^- Standards: none")

    def test_mechanism_maps_every_scenario_to_its_91_pattern(self):
        rows = dict(re.findall(r"(?m)^\| ([a-z-]+) \| [^|]+ \| ([^|]+) \|$", read("mechanism.md")))
        for mode in MODES:
            self.assertIn(mode, rows)
        self.assertIn("1091053", rows["win-keepalive"])
        for mode in ("tls-retry-reset", "internet-scan", "tls-retry-reset-nat"):
            self.assertIn("1091001", rows[mode])
            self.assertIn("1092002", rows[mode])

    def test_second_pass_variant_is_disclosed_and_cited(self):
        mech = read("mechanism.md")
        section = mech.split("## Second-pass variant (designed after the first replay)\n", 1)[1].split("\n## ", 1)[0]
        self.assertIn("after the first post-hoc replay", section)
        self.assertIn("no knob was raised", section)
        self.assertIn("**Prediction, written before the capture.**", section)
        self.assertIn("**No internet-scan variant (AC2 of #61).**", section)
        table = re.findall(r"(?m)^\| ([a-z][^|]+?) \| ([^|]+?) \| (.+) \|$", section)
        params = {name: source for name, _value, source in table}
        for name in ("devices behind one NAT address", "what each device does", "address sharing", "start times"):
            self.assertIn(name, params)
        for name in ("devices behind one NAT address", "address sharing"):
            self.assertRegex(params[name], r"\]\(https://[^)]+\)")
        self.assertIn("not a measured value", params["start times"])
        for source in params.values():
            self.assertNotRegex(source, r"US26|CIC-IDS|attack-us26|fp/README")
        self.assertIn("5 home devices", read("mission.md"))
        self.assertEqual(len(noise.HOME_DEVICES), 5)


class SkillContract(unittest.TestCase):
    """AC2 on the cyberlab side: attack missions attach the filtered default benign set."""

    def test_mission_reference_has_the_shared_library_shape_and_exclusions(self):
        ref = read("references/mission.md", SKILL)
        self.assertIn("| **Benign scenario library (shared)**", ref)
        attack_pair = next(l for l in ref.splitlines() if l.startswith("| **Attack pair**"))
        self.assertIn("default benign set", attack_pair)
        section = re.search(r"## Benign scenario library\n(?P<body>.*?)\n## ", ref, re.S).group("body")
        for mode in MODES:
            self.assertRegex(section, r"(?m)^\| `%s` \| \S" % re.escape(mode))
        self.assertIn("reference its traces by path", section)
        self.assertIn("post-hoc", section)
        self.assertIn("198.51.100.160/28", section)
        threshold = next(l for l in ref.splitlines() if "stays under every condition the rule tests" in l)
        self.assertIn("mission's own benign", threshold)

    def test_skill_attaches_the_default_set_and_reports_it(self):
        skill = read("SKILL.md", SKILL)
        self.assertRegex(skill, r"(?m)^  version: 1\.([6-9]|[1-9][0-9])\.[0-9]+$")  # 1.6.0 added the set
        self.assertIn("**Default benign set.**", skill)
        self.assertIn("--from benign-noise", skill)
        self.assertTrue(any(l.startswith("Benign set:") for l in skill.splitlines()))

    def test_lab_authoring_lists_the_template_and_how_to_attach(self):
        doc = read("references/lab-authoring.md", SKILL)
        self.assertRegex(doc, r"(?m)^\| `benign-noise` \| win-keepalive, tls-retry-reset, browser-cdn-burst, "
                              r"dns, rdp, smb, internet-scan, tls-retry-reset-nat, dns-cdn, rdp-tls, tls-nosni, "
                              r"http-exe-download \|")
        self.assertIn("## Attaching benign scenarios", doc)
        self.assertIn("198.51.100.160/28", doc)

    def test_an_eval_covers_an_attack_mission_with_the_default_set(self):
        evals = json.loads(read("evals/evals.json", SKILL))["evals"]
        hits = [e for e in evals if any("benign-noise" in x for x in e["expectations"])]
        self.assertEqual(len(hits), 1)
        text = " ".join(hits[0]["expectations"])
        self.assertIn("excluded", text)
        self.assertIn("post-hoc", text)


def active_services(mode):
    """The compose services that start in a mode: no profiles, or a profiles list naming the mode."""
    text = read("docker-compose.yml")
    body = text.split("\nservices:\n", 1)[1]
    anchors, active = {}, []
    for block in re.split(r"(?m)^  (?=[a-z0-9-]+:\n)", body)[1:]:
        name = block.split(":", 1)[0]
        m = re.search(r"(?m)^    profiles: (?:&(\w+) )?(\*\w+|\[[^\]]*\])", block)
        if not m:
            active.append(name)
            continue
        value = m.group(2)
        modes = anchors[value[1:]] if value.startswith("*") else [x.strip() for x in value[1:-1].split(",")]
        if m.group(1):
            anchors[m.group(1)] = modes
        if mode in modes:
            active.append(name)
    return active


class ProfileGating(unittest.TestCase):
    """Issue #77: the real-tool modes start at most 4 containers; the first-pass modes start what they did."""

    def test_real_tool_modes_start_four_containers_or_fewer(self):
        for mode in REAL_TOOL:
            with self.subTest(mode=mode):
                active = active_services(mode)
                self.assertLessEqual(len(active), 4, active)
                for svc in ("victim", "capture", "generator"):
                    self.assertIn(svc, active)
                self.assertEqual("servers" in active, mode != "http-exe-download")
                self.assertNotIn("responders", active)

    def test_first_pass_modes_keep_every_service_they_had(self):
        before = ["victim", "responders", "capture", "generator", "internet-1", "internet-2", "internet-3",
                  "router"] + list(HOME)
        for mode in FIRST_PASS:
            with self.subTest(mode=mode):
                active = active_services(mode)
                self.assertEqual(sorted(active), sorted(before))

    def test_optional_dependencies_are_marked_not_required(self):
        gen = read("docker-compose.yml").split("\n  generator:\n", 1)[1].split("\n  internet-1:", 1)[0]
        for dep in ("responders", "router", "servers"):
            self.assertRegex(gen, r"%s: \{ condition: service_healthy, required: false \}" % dep)

    def test_the_runner_exports_the_mode_as_the_compose_profile(self):
        cli = read(os.path.join(SCRIPTS, "cyberlab"), base="/")
        self.assertIn('COMPOSE_PROFILES="$mode"', cli)
        self.assertIn('COMPOSE_PROFILES="$m"', cli)
        self.assertIn("docker compose --profile '*' down", cli)

    def test_the_policy_allows_profiles(self):
        cfg = resolved_compose("dns-cdn")
        self.assertEqual(sorted(cfg["services"]), ["capture", "generator", "servers", "victim"])
        self.assertEqual(cfg["services"]["servers"]["profiles"], ["dns-cdn", "rdp-tls", "tls-nosni"])
        p = run_policy(cfg)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)


class RealToolScenarios(unittest.TestCase):
    """Issue #77: dns-cdn, rdp-tls, tls-nosni and http-exe-download drive real clients."""

    def knobs(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            return noise.client_knobs()

    def test_dig_answers_are_parsed_into_addresses(self):
        out = ("; <<>> DiG 9.18 <<>> @198.51.100.162 www.shop.cdn.invalid A\n;; ->>HEADER<<- opcode: QUERY, "
               "status: NOERROR, id: 1\n\nwww.shop.cdn.invalid.\t60\tIN\tA\t203.0.113.32\n"
               "www.shop.cdn.invalid.\t60\tIN\tA\t203.0.113.33\n")
        with mock.patch.object(noise, "run_tool", return_value=out):
            self.assertEqual(noise.dig_lookup(VICTIM, "www.shop.cdn.invalid", "A"), ["203.0.113.32", "203.0.113.33"])
        with mock.patch.object(noise, "run_tool", return_value=";; status: NXDOMAIN"):
            with self.assertRaises(RuntimeError):
                noise.dig_lookup(VICTIM, "x.cdn.invalid", "A")

    def test_dns_cdn_resolves_each_name_twice_one_ttl_apart(self):
        calls = []

        def fake(server, name, qtype):
            calls.append((name, qtype))
            return ["203.0.113.%d" % i for i in range(8)] if qtype == "A" else []

        with mock.patch.object(noise, "dig_lookup", side_effect=fake), \
             mock.patch.object(noise.time, "sleep") as slept, mock.patch("sys.stdout"):
            noise.dns_cdn(VICTIM, self.knobs())
        self.assertEqual(len(calls), 2 * len(noise.CDN_NAMES) * 2)
        self.assertEqual(calls[:2], [(noise.CDN_NAMES[0], "AAAA"), (noise.CDN_NAMES[0], "A")])
        slept.assert_called_once_with(60 + 1)

    def test_dns_cdn_fails_on_a_wrong_record_count(self):
        with mock.patch.object(noise, "dig_lookup", return_value=["203.0.113.1"]), \
             mock.patch.object(noise.time, "sleep"):
            with self.assertRaises(RuntimeError):
                noise.dns_cdn(VICTIM, self.knobs())

    def test_rdp_tls_runs_rdesktop_by_address_and_accepts_the_timeout(self):
        with mock.patch.object(noise, "run_tool", return_value="") as run, mock.patch("sys.stdout"):
            noise.rdp_tls(VICTIM, self.knobs())
        argv, kw = run.call_args[0][0], run.call_args[1]
        self.assertIn("rdesktop", argv)
        self.assertEqual(argv[-1], VICTIM)
        self.assertEqual(argv[argv.index("-u") + 1], "Administrator")
        self.assertNotIn("-p", argv)   # no password (safety rule 5)
        self.assertEqual(kw["accept"], (0, 124))

    def test_tls_nosni_reaches_the_appliance_by_address(self):
        with mock.patch.object(noise, "run_tool", return_value="200") as run:
            noise.tls_nosni(VICTIM, self.knobs())
        urls = [c[0][0][-1] for c in run.call_args_list]
        self.assertEqual(urls, ["https://%s:8443%s" % (VICTIM, p) for p in noise.APPLIANCE_PATHS])
        self.assertTrue(all("-k" in c[0][0] for c in run.call_args_list))

    def test_http_exe_download_sends_browser_headers_and_referer(self):
        with mock.patch.object(noise, "run_tool", return_value="200") as run:
            noise.http_exe_download(VICTIM, self.knobs())
        argvs = [c[0][0] for c in run.call_args_list]
        self.assertEqual([a[-1] for a in argvs], ["http://%s%s" % (VICTIM, p)
                                                    for p in (noise.DOWNLOAD_PAGE,) + noise.DOWNLOADS])
        for argv in argvs:
            self.assertTrue(any(x.startswith("User-Agent: Mozilla/5.0 (Windows NT 10.0") for x in argv))
        self.assertTrue(all(any(x.startswith("Referer: ") for x in a) for a in argvs[1:]))
        self.assertFalse(any(x.startswith("Referer: ") for x in argvs[0]))

    def test_a_tool_failure_fails_the_scenario(self):
        with mock.patch.object(noise, "run_tool", return_value="404"):
            with self.assertRaises(RuntimeError):
                noise.tls_nosni(VICTIM, self.knobs())

    def test_bad_cdn_knobs_raise(self):
        for env in ({"CDN_TTL": "0"}, {"CDN_TTL": "181"}, {"CDN_RECORDS": "17"}, {"CDN_RECORDS": "x"}):
            with self.subTest(env=env), mock.patch.dict(os.environ, env, clear=True):
                with self.assertRaises(noise.KnobError):
                    noise.client_knobs()


class ServersImage(unittest.TestCase):
    """The servers sidecar: rotating zone plan, fail-closed knobs, certificates without SAN, TLS 1.2."""

    def plan(self, rnd, **env):
        return subprocess.run(["sh", os.path.join(LAB, "servers-image", "servers.sh"), "--plan", str(rnd)],
                              env=dict(os.environ, **env), capture_output=True, text=True)

    def test_the_rotation_reaches_more_than_ten_addresses_per_name_in_two_lookups(self):
        d = compose_defaults()
        records = int(d["CDN_RECORDS"])
        rounds = [self.plan(k) for k in (0, 1)]
        for p in rounds:
            self.assertEqual(p.returncode, 0, p.stderr)
        for name in ("www.shop", "img.shop", "api.app"):
            sets = [{l.split()[-1] for l in p.stdout.splitlines() if l.startswith("update add %s." % name)}
                    for p in rounds]
            self.assertEqual([len(s) for s in sets], [records, records])
            self.assertEqual(len(sets[0] | sets[1]), records + records // 2)   # 12 with the defaults
            self.assertTrue(all(a.startswith("203.0.113.") for a in sets[0] | sets[1]))
        self.assertIn(" %s A " % d["CDN_TTL"], rounds[0].stdout)
        self.assertTrue(rounds[0].stdout.rstrip().endswith("send"))

    def test_expectations_follow_the_cdn_knobs(self):
        d = compose_defaults()
        records, ttl = int(d["CDN_RECORDS"]), int(d["CDN_TTL"])
        self.assertIn("dns.count.answers==%d" % records, json.dumps(expectations()["dns-cdn.pcap"]))
        self.assertEqual(find("dns-cdn.pcap", "dns.resp.ttl==%d" % ttl)["min"], 2 * len(noise.CDN_NAMES))
        self.assertEqual(find("dns-cdn.pcap", "www.shop.cdn.invalid", distinct="dns.a")["min"],
                         records + records // 2)

    def test_bad_knobs_fail_closed(self):
        for env in ({"CDN_TTL": "0"}, {"CDN_TTL": "abc"}, {"CDN_RECORDS": "99"}):
            with self.subTest(env=env):
                p = self.plan(0, **env)
                self.assertEqual(p.returncode, 2)
                self.assertEqual(p.stdout, "")

    def test_certificates_have_no_san_and_tls_is_pinned_to_1_2(self):
        df = read("servers-image/Dockerfile")
        self.assertEqual(df.count("openssl req -x509 -newkey"), 2)
        self.assertNotIn("subjectAltName=", df)
        self.assertIn("ssl_protocols=TLSv1.2", df)
        self.assertIn("ssl_protocols TLSv1.2;", read("servers-image/appliance.conf"))
        self.assertRegex(df, r"(?m)^FROM debian:12-slim@sha256:[0-9a-f]{64}$")
        self.assertRegex(read("generator-image/Dockerfile"), r"(?m)^FROM python:3\.12-slim-bookworm@sha256:[0-9a-f]{64}$")

    def test_every_apt_package_is_pinned(self):
        for path in ("servers-image/Dockerfile", "generator-image/Dockerfile"):
            text = read(path)
            pkgs = re.findall(r"(?m)^\s+((?:[a-z0-9][a-z0-9.+-]*(?:=\S+)?\s*)+)\\?$",
                              text.split("--no-install-recommends", 1)[1].split("&&", 1)[0])
            names = " ".join(pkgs).split()
            self.assertTrue(names, path)
            for pkg in names:
                with self.subTest(path=path, pkg=pkg):
                    self.assertIn("=", pkg)

    def test_download_stubs_are_inert(self):
        conf = read("nginx.conf")
        bodies = re.findall(r"return 200 '(MZ[^']*)'", conf)
        self.assertEqual(len(bodies), 2)
        for body in bodies:
            self.assertIn("LAB-INERT-STUB", body)
            self.assertNotIn("PE", body.replace("PE header", ""))
        for path in noise.DOWNLOADS + (noise.DOWNLOAD_PAGE,):
            self.assertIn("location = %s " % path, conf)


class RuleClassTags(unittest.TestCase):
    """Issue #77 AC3: the scenario table documents the rule-class tags."""

    def test_tags_are_in_the_scenario_table(self):
        ref = read("references/mission.md", SKILL)
        section = re.search(r"## Benign scenario library\n(?P<body>.*?)\n## ", ref, re.S).group("body")
        tags = dict(re.findall(r"(?m)^\| `([a-z-]+)` \| [^|]+ \| ([^|]+) \|$", section))
        self.assertEqual(sorted(tags), sorted(MODES))
        self.assertIn("`dns-heuristic`", tags["dns-cdn"])
        self.assertIn("`tls-heuristic`", tags["rdp-tls"])
        self.assertIn("`tls-heuristic`", tags["tls-nosni"])
        self.assertIn("`file-download-policy`", tags["http-exe-download"])
        self.assertIn("Strength: policy", section)
        self.assertIn("Strength: presence-only", section)

    def test_real_tool_variants_are_disclosed_as_post_hoc(self):
        mech = read("mechanism.md")
        section = mech.split("## Real-tool scenarios (third pass, designed after the batch-3 measurements)\n", 1)[1]
        section = section.split("\n## ", 1)[0]
        self.assertIn("post-hoc", section)
        self.assertIn("The first-pass and second-pass scenarios and every knob default above are unchanged", section)
        for line in read("mission.md").splitlines():
            if any(line.startswith("- Traces: %s.pcap" % m) for m in REAL_TOOL):
                self.assertIn("Third-pass variant (issue #77)", line)


if __name__ == "__main__":
    unittest.main()
