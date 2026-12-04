"""Static and unit checks for the nat-gateway NAT/firewall topology lab (issue #60).

Run from the repo root: python3 -m unittest discover -s tests
These tests never start Docker or send traffic: router.sh runs in its --dry-run mode under /bin/sh, the
traffic script runs with its sockets mocked, and the live runs are `cyberlab run <lab> <mode>`.
"""
import importlib.util
import io
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LABS = os.path.join(ROOT, "skills", "cyberlab", "assets", "labs")
LAB = os.path.join(LABS, "nat-gateway")
SCRIPTS = os.path.join(ROOT, "skills", "cyberlab", "scripts")
POLICY = os.path.join(SCRIPTS, "lab_policy.py")
ROUTER = os.path.join(LAB, "router.sh")
INHIBIT = "com.docker.network.bridge.inhibit_ipv4"
MODES = ("attack", "benign", "attack-one-to-one", "attack-scan")
INSIDE, OUTSIDE = "198.51.100.64/27", "198.51.100.192/27"
GW_IN, GW_OUT, VICTIM = "198.51.100.65", "198.51.100.193", "198.51.100.66"
SOURCES = ("attacker-a", "attacker-b", "user-1", "user-2", "user-3")
sys.path.insert(0, SCRIPTS)
import trace_doc
import verify

spec = importlib.util.spec_from_file_location("nat_traffic_issue60", os.path.join(LAB, "nat_traffic.py"))
traffic = importlib.util.module_from_spec(spec)
spec.loader.exec_module(traffic)


def read(name):
    with open(os.path.join(LAB, name), encoding="utf-8") as fh:
        return fh.read()


def expectations():
    return json.loads(read("expect.json"))


def unset_default(value):
    """A compose ${VAR:-default} reference resolved to its default, as an unset variable would."""
    return re.sub(r"\$\{\w+:-([^}]*)\}", r"\1", value)


def compose_services(path=None):
    """{service: {"networks": {net: ipv4}, "network_mode", "env": {k: v}, "cap_add", "init", "image"}} read
    from a lab's docker-compose.yml text (no YAML library in the repo; default: this lab's): enough for the
    topology checks."""
    if path is None:
        text = read("docker-compose.yml")
    else:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    body = text.split("\nservices:\n", 1)[1]
    chunks = re.split(r"^  ([a-z0-9-]+):[ \t]*(?:#[^\n]*)?\n", body, flags=re.M)[1:]
    services = {}
    anchors = {}
    for name, chunk in zip(chunks[::2], chunks[1::2]):
        nets = {n: unset_default(a) for n, a in
                re.findall(r"(\w+):(?: \{|\n\s+) ?ipv4_address: (\$\{\w+:-[\d.]+\}|[\d.]+)", chunk)}
        mode = re.search(r'network_mode: "([^"]+)"', chunk)
        env = {}
        m = re.search(r"environment:(?: &(\w+))?[ \t]*(?:#[^\n]*)?\n((?:      .*\n)+)", chunk)
        ref = re.search(r"environment: \*(\w+)", chunk)
        if m:
            for line in m.group(2).splitlines():
                merge = re.match(r"\s+<<: \*(\w+)", line)
                if merge:
                    env.update(anchors[merge.group(1)])
                    continue
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                k, _, v = line[2:].partition("=") if line.startswith("- ") else line.partition(": ")
                env[k] = unset_default(v.strip('"'))
            if m.group(1):
                anchors[m.group(1)] = dict(env)
        elif ref:
            env = dict(anchors[ref.group(1)])
        caps = re.search(r"cap_add: \[([^\]]*)\]", chunk)
        image = re.search(r"^    image: (\S+)", chunk, flags=re.M)
        services[name] = {"networks": nets, "network_mode": mode.group(1) if mode else None, "env": env,
                          "image": unset_default(image.group(1)) if image else None,
                          "cap_add": [c.strip() for c in caps.group(1).split(",")] if caps else [],
                          "init": "init: true" in chunk}
    return services


ROUTER_ENV = compose_services()["router"]["env"]


def resolved_compose(mode):
    """A hand-built `docker compose config --format json` for this lab with MODE=PCAP=<mode>."""
    name = "cyberlab-nat-gateway"
    bind = lambda src, tgt: {"type": "bind", "source": os.path.join(LAB, src), "target": tgt,
                             "read_only": True, "bind": {"create_host_path": True}}
    coord = {"type": "volume", "source": "coord", "target": "/coord", "volume": {}}
    ready = {"router": {"condition": "service_healthy"}, "inside-hosts": {"condition": "service_healthy"},
             "capture": {"condition": "service_healthy"}}
    env = dict(ROUTER_ENV, MODE=mode)
    services = {
        "router": {"build": {"context": os.path.join(LAB, "router-image"), "dockerfile": "Dockerfile"},
                   "init": True, "cap_add": ["NET_ADMIN"], "environment": env,
                   "networks": {"outside": {"ipv4_address": GW_OUT}, "inside": {"ipv4_address": GW_IN}},
                   "volumes": [bind("router.sh", "/lab/router.sh")],
                   "command": ["sh", "/lab/router.sh", "gateway"]},
        "victim": {"image": "nginx:1.27-alpine", "networks": {"inside": {"ipv4_address": VICTIM}},
                   "volumes": [bind("nginx.conf", "/etc/nginx/conf.d/default.conf"),
                               bind("htpasswd", "/etc/nginx/htpasswd")]},
        "inside-hosts": {"build": {"context": os.path.join(LAB, "router-image"), "dockerfile": "Dockerfile"},
                         "init": True, "network_mode": "service:victim", "cap_add": ["NET_ADMIN"],
                         "depends_on": {"victim": {"condition": "service_started"}}, "environment": env,
                         "volumes": [bind("router.sh", "/lab/router.sh")],
                         "command": ["sh", "/lab/router.sh", "hosts"]},
        "capture": {"image": "cyberlab/tools:local", "network_mode": "service:victim",
                    "command": ["tcpdump", "-Z", "root", "-i", "eth0", "-B", "32768", "--immediate-mode", "-U",
                                "-w", "/cap/%s.pcap" % mode, "tcp", "or", "icmp"]},
        "generator": {"image": "python:3.12-slim", "networks": {"outside": {"ipv4_address": "198.51.100.199"}},
                      "depends_on": ready, "volumes": [bind("nat_traffic.py", "/lab/nat_traffic.py"), coord],
                      "command": ["python", "/lab/nat_traffic.py", "coordinate", mode, *SOURCES]},
    }
    for i, src in enumerate(SOURCES):
        role = "attacker" if src.startswith("attacker") else "user"
        services[src] = {"image": "python:3.12-slim",
                         "networks": {"outside": {"ipv4_address": "198.51.100.%d" % (194 + i)}},
                         "depends_on": ready, "environment": compose_services()[src]["env"],
                         "volumes": [bind("nat_traffic.py", "/lab/nat_traffic.py"), coord],
                         "command": ["python", "/lab/nat_traffic.py", "source", role, mode, src]}
    net = lambda key, subnet: {"name": "%s_%s" % (name, key), "driver": "bridge", "internal": True,
                               "driver_opts": {INHIBIT: "true"}, "ipam": {"config": [{"subnet": subnet}]}}
    return {"name": name, "networks": {"outside": net("outside", OUTSIDE), "inside": net("inside", INSIDE)},
            "volumes": {"coord": {"name": name + "_coord"}}, "services": services}


def router(*args, env=None, drop=()):
    """Run router.sh under /bin/sh with the compose router environment (plus env, minus drop)."""
    full = {k: v for k, v in dict(ROUTER_ENV, **(env or {})).items() if k not in drop}
    full["PATH"] = os.environ.get("PATH", "/usr/bin:/bin")
    return subprocess.run(["sh", ROUTER, *args], env=full, capture_output=True, text=True)


def dry_rules(mode, **env):
    p = router("gateway", "--dry-run", env=dict(env, MODE=mode))
    if p.returncode != 0:
        raise AssertionError(p.stderr)
    return [l for l in p.stdout.splitlines() if not l.startswith("router:")]


class IsolationPolicy(unittest.TestCase):
    def test_resolved_compose_passes_the_isolation_policy_in_every_mode(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                p = subprocess.run([sys.executable, POLICY, "--lab-dir", LAB, "--runner",
                                    "--tools-image", "cyberlab/tools:local"],
                                   input=json.dumps(resolved_compose(mode)), capture_output=True, text=True)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertIn("RESULT PASS isolation policy", p.stdout)

    def test_compose_uses_no_sysctls_ports_or_extra_capabilities(self):
        compose = read("docker-compose.yml")
        for forbidden in ("sysctls:", "privileged:", "network_mode: host", "ports:", "mac_address"):
            self.assertNotIn(forbidden, compose)
        self.assertEqual(compose.count("internal: true"), 2)
        self.assertEqual(compose.count(INHIBIT + ': "true"'), 2)
        for name, svc in compose_services().items():
            self.assertLessEqual(set(svc["cap_add"]), {"NET_ADMIN"}, name)


class Topology(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.svc = compose_services()

    def test_inside_and_outside_subnets_overlap_no_other_template(self):
        mine = [ipaddress.ip_network(INSIDE), ipaddress.ip_network(OUTSIDE)]
        self.assertIn("subnet: " + INSIDE, read("docker-compose.yml"))
        self.assertIn("subnet: " + OUTSIDE, read("docker-compose.yml"))
        for lab in sorted(os.listdir(LABS)):
            path = os.path.join(LABS, lab, "docker-compose.yml")
            if lab == "nat-gateway" or not os.path.isfile(path):
                continue
            with open(path, encoding="utf-8") as fh:
                for raw in re.findall(r"subnet: (?:\$\{\w+:-)?([\d./]+)", fh.read()):
                    other = ipaddress.ip_network(raw)
                    for net in mine:
                        self.assertFalse(net.overlaps(other), f"{net} overlaps {lab}'s {other}")

    def test_router_is_the_only_service_on_both_networks(self):
        both = [n for n, s in self.svc.items() if len(s["networks"]) >= 2]
        self.assertEqual(both, ["router"])
        self.assertEqual(self.svc["router"]["networks"], {"outside": GW_OUT, "inside": GW_IN})

    def test_every_networked_service_pins_an_address_in_its_network(self):
        subnets = {"inside": ipaddress.ip_network(INSIDE), "outside": ipaddress.ip_network(OUTSIDE)}
        for name, s in self.svc.items():
            with self.subTest(service=name):
                if s["network_mode"]:
                    self.assertEqual(s["network_mode"], "service:victim")
                    continue
                self.assertTrue(s["networks"], f"{name} has neither a pinned network nor network_mode")
                for net, addr in s["networks"].items():
                    self.assertIn(ipaddress.ip_address(addr), subnets[net])

    def test_pinned_alias_and_pool_addresses_never_collide(self):
        env = ROUTER_ENV
        n, sources = int(env["INSIDE_HOSTS"]), env["SOURCES"].split()
        first = lambda key: ipaddress.ip_address(env[key])
        used = [a for s in self.svc.values() for a in s["networks"].values()]
        used += [str(first("INSIDE_HOST_FIRST") + k) for k in range(n)]
        used += [str(first("SCAN_ALIAS_FIRST") + k) for k in range(n)]
        used += [str(first("SNAT_POOL_FIRST") + k) for k in range(len(sources))]
        self.assertEqual(len(used), len(set(used)), sorted(a for a in used if used.count(a) > 1))
        for k in range(n):
            self.assertIn(first("INSIDE_HOST_FIRST") + k, ipaddress.ip_network(INSIDE))
            self.assertIn(first("SCAN_ALIAS_FIRST") + k, ipaddress.ip_network(OUTSIDE))

    def test_router_environment_matches_the_pinned_addresses(self):
        env = ROUTER_ENV
        self.assertEqual(env["INSIDE_NET"], INSIDE)
        self.assertEqual(env["OUTSIDE_NET"], OUTSIDE)
        self.assertEqual(env["VICTIM"], self.svc["victim"]["networks"]["inside"])
        self.assertEqual(env["SOURCES"].split(), [self.svc[s]["networks"]["outside"] for s in SOURCES])
        self.assertEqual(env["NAT_ROLE"], "gateway")
        self.assertEqual(self.svc["inside-hosts"]["env"], env)   # the sidecar shares the router's values

    def test_long_running_helpers_use_an_init_for_fast_teardown(self):
        self.assertTrue(self.svc["router"]["init"])
        self.assertTrue(self.svc["inside-hosts"]["init"])

    def test_sources_are_not_named_like_multi_attacker_topology_sources(self):
        # attacker-N with ATTACK_RATE would make trace_doc record a #52 topology block for this lab
        self.assertNotIn("ATTACK_RATE", read("docker-compose.yml"))
        self.assertFalse(any(re.fullmatch(r"attacker(-\d+)?", n) for n in self.svc))


class Expectations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.expect = expectations()
        cls.svc = compose_services()
        cls.attempts = int(cls.svc["attacker-a"]["env"]["ATTEMPTS"])
        cls.user_requests = int(cls.svc["user-1"]["env"]["USER_REQUESTS"])
        cls.hosts = int(ROUTER_ENV["INSIDE_HOSTS"])
        cls.ports = cls.svc["attacker-a"]["env"]["SCAN_PORTS"].split(",")

    def find(self, trace, **match):
        return next(e for e in self.expect["traces"][trace] if all(e.get(k) == v for k, v in match.items()))

    def test_defaults_are_the_documented_ones(self):
        self.assertEqual((self.attempts, self.user_requests, self.hosts, len(self.ports)), (30, 5, 20, 5))

    def test_traces_match_the_modes_of_router_script_and_expect(self):
        self.assertEqual(tuple(t[:-5] for t in self.expect["traces"]), MODES)
        self.assertEqual(tuple(ROUTER_ENV["MODES"].split()), MODES)
        self.assertEqual(traffic.MODES, MODES)
        self.assertEqual(ROUTER_ENV["ONE_TO_ONE_MODES"], "attack-one-to-one")

    def test_every_expectation_uses_only_keys_verify_supports(self):
        for trace, items in self.expect["traces"].items():
            for e in items:
                self.assertLessEqual(set(e), verify.KEYS, (trace, e))
                self.assertTrue(e.get("claim"), (trace, e))

    def test_attack_shows_a_single_inside_source_address(self):   # AC2
        req = self.find("attack.pcap", filter="http.request && ip.dst==" + VICTIM, distinct="ip.src")
        syn = self.find("attack.pcap", filter="tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==" + VICTIM)
        for e in (req, syn):
            self.assertEqual((e["min"], e["max"]), (1, 1))

    def test_attack_counts_follow_the_knob_defaults(self):
        requests = self.find("attack.pcap", filter="http.request && ip.src==%s && ip.dst==%s" % (GW_IN, VICTIM))
        self.assertEqual(requests["min"], 2 * self.attempts + 3 * (self.user_requests + 1))
        fails = next(e for e in self.expect["traces"]["attack.pcap"] if e["filter"].startswith("http.response.code==401"))
        self.assertEqual(fails["min"], 2 * self.attempts)
        ok = next(e for e in self.expect["traces"]["attack.pcap"] if e["filter"].startswith("http.response.code==200"))
        self.assertEqual(ok["min"], 3 * (self.user_requests + 1))
        agents = self.find("attack.pcap", distinct="http.user_agent")
        self.assertEqual(agents["min"], len(SOURCES))

    def test_benign_has_no_failed_login(self):
        self.assertEqual(self.find("benign.pcap", filter="http.response.code==401")["max"], 0)
        ok = next(e for e in self.expect["traces"]["benign.pcap"] if e["filter"].startswith("http.response.code==200"))
        self.assertEqual(ok["min"], 3 * (self.user_requests + 1))

    def test_one_to_one_groups_401s_by_the_client_address(self):
        per = self.find("attack-one-to-one.pcap", filter="http.response.code==401", per="ip.dst")
        self.assertEqual(per["min"], self.attempts)
        distinct = self.find("attack-one-to-one.pcap", filter="http.response.code==401", distinct="ip.dst")
        self.assertEqual((distinct["min"], distinct["max"]), (2, 2))
        sources = self.find("attack-one-to-one.pcap", filter="http.request && ip.dst==" + VICTIM)
        self.assertEqual((sources["min"], sources["max"]), (len(SOURCES), len(SOURCES)))

    def test_scan_thresholds_follow_inside_hosts_and_the_port_list(self):   # AC4
        syn = "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.src==" + GW_IN
        hosts = self.find("attack-scan.pcap", filter=syn, distinct="ip.dst")
        self.assertEqual((hosts["min"], hosts["max"]), (self.hosts, self.hosts))
        ports = self.find("attack-scan.pcap", filter=syn, distinct="tcp.dstport")
        self.assertEqual((ports["min"], ports["max"]), (len(self.ports), len(self.ports)))
        total = next(e for e in self.expect["traces"]["attack-scan.pcap"] if e["filter"] == syn and "distinct" not in e)
        self.assertEqual(total["min"], self.hosts * len(self.ports))
        self.assertGreaterEqual(self.hosts, 20)

    def test_every_trace_rejects_any_outside_address(self):
        for trace, items in self.expect["traces"].items():
            guard = next(e for e in items if e["filter"] == "ip.src==%s || ip.dst==%s" % (OUTSIDE, OUTSIDE))
            self.assertEqual(guard["max"], 0, trace)


class RouterDryRun(unittest.TestCase):
    def test_masquerade_modes_forward_port_80_and_rewrite_every_source(self):
        for mode in ("attack", "benign", "attack-scan"):
            with self.subTest(mode=mode):
                rules = dry_rules(mode)
                self.assertIn("iptables -t nat -A PREROUTING -i <outside-if> -d <outside-addr> -p tcp --dport 80 "
                              "-j DNAT --to-destination %s:80" % VICTIM, rules)
                self.assertEqual([r for r in rules if "POSTROUTING" in r],
                                 ["iptables -t nat -A POSTROUTING -o <inside-if> -j MASQUERADE"])

    def test_one_to_one_maps_each_source_to_its_own_pool_address_held_by_the_router(self):
        rules = dry_rules("attack-one-to-one")
        pairs = [("198.51.100.%d" % (194 + k), "198.51.100.%d" % (87 + k)) for k in range(5)]
        for src, pool in pairs:
            self.assertIn("ip addr add %s/32 dev <inside-if>" % pool, rules)   # B1: the victim's ARP finds it
            self.assertIn("iptables -t nat -A POSTROUTING -o <inside-if> -s %s -j SNAT --to-source %s" % (src, pool), rules)
        self.assertFalse(any("MASQUERADE" in r for r in rules))

    def test_scan_aliases_map_one_to_one_to_the_inside_hosts(self):
        rules = dry_rules("attack-scan")
        dnat = [r for r in rules if "PREROUTING" in r and "--dport" not in r]
        self.assertEqual(len(dnat), 20)
        self.assertEqual(dnat[0], "iptables -t nat -A PREROUTING -i <outside-if> -d 198.51.100.201 -j DNAT --to-destination 198.51.100.67")
        self.assertEqual(dnat[-1], "iptables -t nat -A PREROUTING -i <outside-if> -d 198.51.100.220 -j DNAT --to-destination 198.51.100.86")

    def test_forwarding_fails_closed_and_no_route_is_added(self):   # C4
        rules = dry_rules("attack")
        self.assertEqual(rules[0], "iptables -P FORWARD DROP")
        self.assertEqual([r for r in rules if r.startswith("iptables -A FORWARD")],
                         ["iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
                          "iptables -A FORWARD -i <outside-if> -o <inside-if> -m conntrack --ctstate DNAT -j ACCEPT"])
        self.assertFalse(any("route" in r for r in rules))

    def test_inside_hosts_is_configurable_within_the_inside_subnet(self):   # AC4
        for n in ("1", "20"):
            with self.subTest(INSIDE_HOSTS=n):
                rules = dry_rules("attack-scan", INSIDE_HOSTS=n)
                self.assertEqual(sum("--to-destination 198.51.100." in r and "--dport" not in r for r in rules), int(n))
                p = router("hosts", "--dry-run", env={"INSIDE_HOSTS": n})
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertEqual(p.stdout.splitlines()[-1], "ip addr add 198.51.100.%d/32 dev <victim-if>" % (66 + int(n)))

    def test_bad_inside_hosts_fails_instead_of_defaulting(self):
        for value, why in (("0", "out of range"), ("21", "runs into the SNAT pool"), ("2x", "not an integer"),
                           ("", "INSIDE_HOSTS is not set")):
            for cmd in ("gateway", "hosts"):
                with self.subTest(value=value, cmd=cmd):
                    p = router(cmd, "--dry-run", env={"INSIDE_HOSTS": value})
                    self.assertEqual(p.returncode, 2)
                    self.assertIn(why, p.stderr)
                    self.assertEqual(p.stdout, "")

    def test_unknown_mode_and_missing_values_fail(self):
        p = router("gateway", "--dry-run", env={"MODE": "attack-slow"})
        self.assertEqual(p.returncode, 2)
        self.assertIn("unknown mode 'attack-slow'", p.stderr)
        p = router("gateway", "--dry-run", drop=("SOURCES",))
        self.assertEqual(p.returncode, 2)
        self.assertIn("SOURCES is not set", p.stderr)
        p = router("gateway", "--dry-run", env={"VICTIM": "198.51.100.300"})
        self.assertEqual(p.returncode, 2)
        self.assertIn("is not an IPv4 address", p.stderr)
        p = router("bogus")
        self.assertEqual(p.returncode, 2)
        self.assertIn("usage", p.stderr)

    def test_an_unknown_second_argument_is_a_usage_error_not_a_live_run(self):
        # a typo such as --dryrun must not fall through to installing real rules
        with tempfile.TemporaryDirectory() as tmp:
            flag = os.path.join(tmp, "ip_forward")
            with open(flag, "w") as fh:
                fh.write("1\n")
            for cmd in ("gateway", "hosts"):
                for arg in ("--dryrun", "-n", "dry-run", "--DRY-RUN"):
                    with self.subTest(cmd=cmd, arg=arg):
                        p = router(cmd, arg, env={"IP_FORWARD_FILE": flag})
                        self.assertEqual(p.returncode, 2)
                        self.assertIn("usage: router.sh gateway|hosts [--dry-run]", p.stderr)
                        self.assertEqual(p.stdout, "")

    def test_gateway_refuses_to_start_unless_ip_forward_is_1(self):   # C5
        with tempfile.TemporaryDirectory() as tmp:
            flag = os.path.join(tmp, "ip_forward")
            with open(flag, "w") as fh:
                fh.write("0\n")
            p = router("gateway", env={"IP_FORWARD_FILE": flag})
            self.assertEqual(p.returncode, 2)
            self.assertIn("net.ipv4.ip_forward is 0", p.stderr)
            self.assertNotIn("iptables", p.stdout)
            with open(flag, "w") as fh:
                fh.write("1\n")
            p = router("gateway", env={"IP_FORWARD_FILE": flag})
            self.assertNotIn("ip_forward", p.stderr)   # past the check: no interface here holds a lab address
            self.assertIn("no interface on both networks", p.stderr)
            p = router("gateway", env={"IP_FORWARD_FILE": os.path.join(tmp, "missing")})
            self.assertEqual(p.returncode, 2)
            self.assertIn("cannot read", p.stderr)


class TrafficScript(unittest.TestCase):
    def source(self, role, mode, name, env, status=None, probe=None):
        calls = []

        def fake_status(host, path, agent, auth=None, port=80):
            calls.append((host, path, agent, auth))
            return status(path, auth) if status else 200

        def fake_probe(host, port):
            calls.append((str(host), port))
            return probe(str(host), port)

        with tempfile.TemporaryDirectory() as coord, \
                mock.patch.object(traffic, "COORD_DIR", coord), \
                mock.patch.object(traffic.time, "sleep", lambda *_a: None), \
                mock.patch.object(traffic, "http_status", side_effect=fake_status), \
                mock.patch.object(traffic, "tcp_probe", side_effect=fake_probe), \
                mock.patch.dict(os.environ, {}, clear=True), mock.patch("sys.stderr", io.StringIO()), \
                mock.patch("sys.stdout", io.StringIO()):
            os.environ.update(env)
            rc = traffic.run_source(role, mode, name)
            markers = {m: os.path.exists(os.path.join(coord, name + "." + m)) for m in ("done", "fail")}
        return rc, calls, markers

    ATTACKER = {"TARGET": GW_OUT, "SEND_MODES": "attack attack-one-to-one attack-scan",
                "SCAN_ALIAS_FIRST": "198.51.100.201", "SCAN_PORTS": "22,80,443,445,3389"}
    USER = {"TARGET": GW_OUT, "SEND_MODES": "attack benign attack-one-to-one"}

    def test_attacker_sends_attempts_wrong_logins_to_the_gateway(self):
        rc, calls, markers = self.source("attacker", "attack", "attacker-a", self.ATTACKER,
                                         status=lambda path, auth: 401)
        self.assertEqual((rc, markers), (0, {"done": True, "fail": False}))
        self.assertEqual(len(calls), 30)
        self.assertTrue(all(c[0] == GW_OUT and c[1] == "/admin/" and c[3][0] == "labuser" for c in calls))
        passwords = [c[3][1] for c in calls]
        self.assertEqual(len(set(passwords)), 30)
        self.assertNotIn("labpass", passwords)
        self.assertEqual({c[2] for c in calls}, {"cyberlab-bruteforce/1.0 (attacker-a)"})

    def test_attacker_fails_when_a_wrong_password_is_accepted(self):
        rc, _, markers = self.source("attacker", "attack", "attacker-b", self.ATTACKER, status=lambda path, auth: 200)
        self.assertEqual((rc, markers), (1, {"done": True, "fail": True}))

    def test_user_browses_then_logs_in_with_the_lab_account(self):
        rc, calls, markers = self.source("user", "benign", "user-2", self.USER)
        self.assertEqual((rc, markers), (0, {"done": True, "fail": False}))
        self.assertEqual([c[1] for c in calls], ["/"] * 5 + ["/admin/"])
        self.assertEqual(calls[-1][3], ("labuser", "labpass"))
        self.assertIsNone(calls[0][3])

    def test_scan_probes_every_alias_on_every_port(self):
        rc, calls, markers = self.source("attacker", "attack-scan", "attacker-a", dict(self.ATTACKER, INSIDE_HOSTS="20"),
                                         probe=lambda host, port: "open" if port == 80 else "closed")
        self.assertEqual((rc, markers), (0, {"done": True, "fail": False}))
        self.assertEqual(len(calls), 100)
        self.assertEqual({c[0] for c in calls}, {"198.51.100.%d" % (201 + k) for k in range(20)})

    def test_scan_fails_on_an_unexpected_port_state(self):
        rc, _, markers = self.source("attacker", "attack-scan", "attacker-a", dict(self.ATTACKER, INSIDE_HOSTS="2"),
                                     probe=lambda host, port: "open")
        self.assertEqual((rc, markers), (1, {"done": True, "fail": True}))

    def test_source_outside_its_send_modes_stays_idle(self):
        rc, calls, markers = self.source("attacker", "benign", "attacker-a", self.ATTACKER)
        self.assertEqual((rc, calls, markers), (0, [], {"done": True, "fail": False}))
        rc, calls, _ = self.source("user", "attack-scan", "user-1", self.USER)
        self.assertEqual((rc, calls), (0, []))

    def test_unknown_mode_or_role_fails_every_source(self):
        for role, mode in (("attacker", "attack-slow"), ("user", ""), ("router", "attack")):
            with self.subTest(role=role, mode=mode):
                rc, calls, markers = self.source(role, mode, "attacker-a", self.ATTACKER)
                self.assertEqual((rc, calls, markers), (1, [], {"done": True, "fail": True}))

    def test_bad_knob_fails_instead_of_defaulting(self):
        cases = [("attack", "ATTEMPTS", "many"), ("attack", "ATTEMPTS", "0"), ("attack", "PACE", "-1"),
                 ("attack", "PACE", "nan"), ("attack", "TARGET", "gateway"), ("attack-scan", "INSIDE_HOSTS", "0"),
                 ("attack-scan", "SCAN_PORTS", "22,443"), ("attack-scan", "SCAN_PORTS", "80,80"),
                 ("attack-scan", "SCAN_ALIAS_FIRST", "")]
        for mode, key, value in cases:
            with self.subTest(knob=key, value=value):
                rc, calls, markers = self.source("attacker", mode, "attacker-a", dict(self.ATTACKER, **{key: value}),
                                                 status=lambda p, a: 401, probe=lambda h, p: "closed")
                self.assertEqual((rc, calls, markers), (1, [], {"done": True, "fail": True}))
        rc, calls, markers = self.source("user", "attack", "user-1", dict(self.USER, USER_REQUESTS="-2"))
        self.assertEqual((rc, calls, markers), (1, [], {"done": True, "fail": True}))

    def test_coordinator_gates_on_every_source(self):
        with tempfile.TemporaryDirectory() as coord, \
                mock.patch.object(traffic, "COORD_DIR", coord), \
                mock.patch.object(traffic.time, "sleep", lambda *_a: None), \
                mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(traffic.run_coordinate("attack-slow", list(SOURCES)), 1)
            for s in SOURCES:
                open(os.path.join(coord, s + ".done"), "w").close()
            self.assertEqual(traffic.run_coordinate("attack", list(SOURCES)), 0)
            open(os.path.join(coord, "user-3.fail"), "w").close()
            self.assertEqual(traffic.run_coordinate("attack", list(SOURCES)), 1)
        with mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(traffic.main(["bogus"]), 2)


def nat_prov(mode, **router_env):
    """A provenance `services` block as cmd_provenance records it from the resolved compose."""
    services = {}
    for name, svc in resolved_compose(mode)["services"].items():
        entry = {k: svc[k] for k in ("image", "network_mode", "environment") if svc.get(k)}
        pinned = trace_doc.pinned_of(svc)
        if pinned:
            entry["ipv4_address"] = pinned
        services[name] = entry
    services["router"]["environment"] = dict(services["router"]["environment"], **router_env)
    return {"origin": "lab capture", "services": services,
            "addresses": {"router": {"ipv4": GW_IN}, "victim": {"ipv4": VICTIM}}}


def lab_prov(lab):
    """A provenance block built from a lab's docker-compose.yml the way cmd_provenance records it (services
    with image, network_mode, environment and pinned ipv4_address), plus its `nat` key when nat_summary
    returns one."""
    services, addresses = {}, {}
    for name, svc in compose_services(os.path.join(LABS, lab, "docker-compose.yml")).items():
        entry = {"image": svc["image"], "network_mode": svc["network_mode"], "environment": svc["env"]}
        entry = {k: v for k, v in entry.items() if v}
        pinned = trace_doc.pinned_of({"networks": {n: {"ipv4_address": a} for n, a in svc["networks"].items()}})
        if pinned:
            entry["ipv4_address"] = pinned
            if isinstance(pinned, str):
                addresses[name] = {"ipv4": pinned}
        services[name] = entry
    prov = {"origin": "lab capture", "services": services, "addresses": addresses}
    nat = trace_doc.nat_summary(prov)
    if nat:
        prov["nat"] = nat
    return prov


def other_labs():
    return [lab for lab in sorted(os.listdir(LABS))
            if lab != "nat-gateway" and os.path.isfile(os.path.join(LABS, lab, "docker-compose.yml"))]


class NonNatLabs(unittest.TestCase):
    MISSION = {"goal": "", "fields": {}, "traces": {}, "log": []}

    def test_the_compose_loader_finds_the_nat_gateway_itself(self):
        # positive control: the same loader on this lab yields a NAT block, so None below is meaningful
        prov = lab_prov("nat-gateway")
        self.assertEqual(prov["services"]["router"]["ipv4_address"], [GW_OUT, GW_IN])
        self.assertEqual(prov["nat"]["gateway"], {"service": "router", "inside": GW_IN, "outside": GW_OUT})

    def test_every_other_lab_template_gets_no_nat_block(self):
        labs = other_labs()
        self.assertGreaterEqual(len(labs), 10)
        pinned_somewhere = 0
        for lab in labs:
            with self.subTest(lab=lab):
                prov = lab_prov(lab)
                self.assertTrue(prov["services"], lab)
                pinned_somewhere += bool(trace_doc.pinned_addresses(prov))
                self.assertIsNone(trace_doc.nat_summary(prov))
                self.assertNotIn("nat", prov)
        self.assertGreaterEqual(pinned_somewhere, 5)   # the loader reads pinned addresses, not just names

    def test_a_non_nat_lab_document_has_no_address_translation_section(self):
        prov = lab_prov("ddos-multi-source")
        victim = prov["services"]["victim"]["ipv4_address"]
        attackers = [s["ipv4_address"] for n, s in prov["services"].items() if n.startswith("attacker-")]
        self.assertEqual(len(attackers), 10)
        rows = [row(i, a, victim, "SYN") for i, a in enumerate(attackers)] + [row(20, victim, attackers[0])]
        who = trace_doc.who_is_who("attack.pcap", prov, {"roles": {}}, self.MISSION, rows)
        self.assertIsNone(who["nat"])
        text = "\n".join(trace_doc.who_section(who))
        self.assertNotIn("Address translation", text)
        self.assertNotIn("NAT gateway", text)


class NatProvenance(unittest.TestCase):
    def test_gateway_addresses_come_from_subnet_membership_not_list_order(self):   # C2
        prov = nat_prov("attack")
        self.assertEqual(prov["services"]["router"]["ipv4_address"], [GW_OUT, GW_IN])   # string order puts .193 first
        nat = trace_doc.nat_summary(prov)
        self.assertEqual(nat["gateway"], {"service": "router", "inside": GW_IN, "outside": GW_OUT})
        self.assertEqual(nat["port_forwards"], [{"protocol": "tcp", "outside": GW_OUT + ":80", "inside": VICTIM + ":80"}])

    def test_translations_list_the_sources_that_send_in_each_mode(self):
        expected = {"attack": list(SOURCES), "benign": ["user-1", "user-2", "user-3"],
                    "attack-one-to-one": list(SOURCES), "attack-scan": ["attacker-a"]}
        for mode, senders in expected.items():
            with self.subTest(mode=mode):
                nat = trace_doc.nat_summary(nat_prov(mode))
                self.assertEqual([t["service"] for t in nat["translations"]], senders)
                self.assertEqual(nat["snat"], "one-to-one" if mode == "attack-one-to-one" else "masquerade")
                originals = {t["service"]: t["original"] for t in nat["translations"]}
                self.assertEqual(originals.get("attacker-a", "198.51.100.194"), "198.51.100.194")

    def test_masquerade_translates_every_source_to_the_gateway_inside_address(self):
        nat = trace_doc.nat_summary(nat_prov("attack"))
        self.assertEqual({t["translated"] for t in nat["translations"]}, {GW_IN})
        self.assertEqual([t["role"] for t in nat["translations"]], ["attacker"] * 2 + ["benign client"] * 3)
        self.assertNotIn("snat_pool", nat)

    def test_router_dry_run_and_nat_summary_agree(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                rules = dry_rules(mode)
                nat = trace_doc.nat_summary(nat_prov(mode))
                aliases = [tuple(re.search(r"-d (\S+) -j DNAT --to-destination (\S+)$", r).groups())
                           for r in rules if "PREROUTING" in r and "--dport" not in r]
                self.assertEqual(aliases, [(h["scan_alias"], h["address"]) for h in nat["inside_hosts"]])
                fwd = next(r for r in rules if "--dport" in r)
                self.assertTrue(fwd.endswith("--to-destination " + nat["port_forwards"][0]["inside"]))
                pairs = [re.search(r"-s (\S+) -j SNAT --to-source (\S+)$", r).groups() for r in rules if "SNAT" in r]
                if nat["snat"] == "one-to-one":
                    sent = {(t["original"], t["translated"]) for t in nat["translations"]}
                    self.assertLessEqual(sent, set(pairs))
                    self.assertEqual(nat["snat_pool"], [p for _, p in pairs])
                else:
                    self.assertEqual(pairs, [])

    def test_inside_hosts_knob_sizes_the_recorded_inside_hosts(self):
        nat = trace_doc.nat_summary(nat_prov("attack-scan", INSIDE_HOSTS="3"))
        self.assertEqual([h["address"] for h in nat["inside_hosts"]], ["198.51.100.67", "198.51.100.68", "198.51.100.69"])
        self.assertEqual({h["service"] for h in nat["inside_hosts"]}, {"victim"})

    def test_labs_without_a_nat_gateway_get_no_nat_block(self):
        ddos_like = {"services": {"victim": {"ipv4_address": "198.51.100.2"}, "generator": {},
                                  **{"attacker-%d" % i: {"ipv4_address": "198.51.100.%d" % (9 + i),
                                                         "environment": ["ATTACK_RATE=8"]} for i in range(1, 11)}}}
        one_net = nat_prov("attack")
        one_net["services"]["router"]["ipv4_address"] = GW_IN
        no_role = nat_prov("attack")
        del no_role["services"]["router"]["environment"]["NAT_ROLE"]
        for prov in ({}, {"services": {}}, ddos_like, one_net, no_role):
            self.assertIsNone(trace_doc.nat_summary(prov))

    def test_an_inconsistent_gateway_environment_is_never_recorded_and_never_raises(self):
        for env in ({"MODE": "attack-slow"}, {"INSIDE_NET": "not-a-net"}, {"INSIDE_HOSTS": "many"},
                    {"OUTSIDE_NET": INSIDE}, {"SOURCES": "198.51.100.999"}, {"FORWARD_PORT": "0"}):
            with self.subTest(env=env):
                self.assertIsNone(trace_doc.nat_summary(nat_prov("attack", **env)))

    def test_cmd_provenance_writes_the_nat_block_only_for_a_nat_lab(self):
        for compose, has_nat in ((resolved_compose("attack"), True),
                                 ({"services": {"victim": {"image": "nginx:1.27-alpine"}}}, False)):
            with tempfile.TemporaryDirectory() as lab:
                os.mkdir(os.path.join(lab, "out"))
                with open(os.path.join(lab, "out", "attack.pcap"), "wb") as f:
                    f.write(b"pcap")
                ctx = {"lab_name": "nat", "lab_host_dir": lab, "inspect": [], "image_ids": [], "compose": compose}
                args = type("Args", (), {"lab": lab, "trace": "attack.pcap", "origin": "lab capture",
                                         "generator": "nat mode attack", "command": "cyberlab run <lab> attack",
                                         "version": "test", "tools_image": "cyberlab/tools:local"})()
                with mock.patch.object(trace_doc, "capinfo", return_value={"Number of packets": "1"}), \
                        mock.patch.object(trace_doc, "tool_versions", return_value="python3"), \
                        mock.patch("sys.stdin", io.StringIO(json.dumps(ctx))), mock.patch("sys.stdout"):
                    trace_doc.cmd_provenance(args)
                with open(os.path.join(lab, "out", "attack.provenance.json")) as f:
                    prov = json.load(f)
                self.assertEqual("nat" in prov, has_nat)
                self.assertNotIn("topology", prov)


def row(n, src, dst, info="HTTP"):
    return {"num": n, "t": n / 10, "len": 60, "esrc": "", "edst": "", "src": src, "dst": dst, "flags": -1,
            "tlen": -1, "proto": "HTTP", "info": info}


class WhoIsWhoWithNat(unittest.TestCase):
    MISSION = {"goal": "", "fields": {}, "traces": {}, "log": []}

    def who(self, mode, rows, roles=()):
        prov = nat_prov(mode)
        prov["nat"] = trace_doc.nat_summary(prov)
        return trace_doc.who_is_who(mode + ".pcap", prov, {"roles": {mode + ".pcap": list(roles)}}, self.MISSION, rows)

    def test_document_lists_original_and_translated_addresses(self):   # AC3
        who = self.who("attack", [row(1, GW_IN, VICTIM), row(2, VICTIM, GW_IN)],
                       roles=[("NAT gateway", GW_IN), ("Victim", "victim")])
        text = "\n".join(trace_doc.who_section(who))
        self.assertIn("### Address translation", text)
        self.assertIn("| Service | Role | Original address (outside, not in this trace) | Seen in this trace as |", text)
        for i, src in enumerate(SOURCES):
            self.assertIn("| `%s` | %s | `198.51.100.%d` | `%s` |"
                          % (src, "Attacker" if src.startswith("attacker") else "Benign client", 194 + i, GW_IN), text)
        self.assertIn("Port forward: `%s:80` → `%s:80` (tcp)." % (GW_OUT, VICTIM), text)

    def test_one_to_one_pool_addresses_are_named_after_their_source(self):
        rows = [row(i, "198.51.100.%d" % (87 + i), VICTIM) for i in range(5)] + [row(9, VICTIM, "198.51.100.87")]
        who = self.who("attack-one-to-one", rows, roles=[("Victim", "victim")])
        roles = {e["addr"]: e["role"] for e in who["rows"]}
        self.assertEqual(roles["198.51.100.87"], "NAT address of attacker-a")
        self.assertEqual(roles["198.51.100.91"], "NAT address of user-3")
        text = "\n".join(trace_doc.who_section(who))
        self.assertIn("| `attacker-b` | Attacker | `198.51.100.195` | `198.51.100.88` |", text)
        self.assertIn("one-to-one SNAT", text)

    def test_inside_hosts_are_attributed_to_the_victim_not_called_spoofed(self):
        rows = [row(k, GW_IN, "198.51.100.%d" % (67 + k), "SYN") for k in range(20)]
        who = self.who("attack-scan", rows, roles=[("NAT gateway", GW_IN)])
        hosts = [e for e in who["rows"] if e["addr"] != GW_IN]
        self.assertEqual(len(hosts), 20)
        self.assertEqual({(e["role"], e["service"]) for e in hosts}, {(trace_doc.INSIDE_HOST_ROLE, "victim")})
        self.assertEqual(who["unresolved"], [])
        text = "\n".join(trace_doc.who_section(who))
        self.assertNotIn("spoofed", text)
        self.assertIn("20 inside host address(es) the NAT gateway forwards to appear in the table", text)
        self.assertIn("`198.51.100.201`–`198.51.100.220` map one to one to the inside hosts "
                      "`198.51.100.67`–`198.51.100.86` (held by `victim`)", text)

    def test_markdown_in_a_service_name_is_escaped_in_the_translation_table(self):
        nat = trace_doc.nat_summary(nat_prov("attack"))
        nat["translations"][0]["service"] = "attacker|a <b>é"
        text = "\n".join(trace_doc.nat_section(nat))
        self.assertIn("| `attacker\\|a <b>é` | Attacker |", text)

    def test_a_lab_without_nat_renders_no_translation_section(self):
        prov = {"origin": "lab capture", "services": {"victim": {"image": "nginx:1.27-alpine"}, "generator": {}},
                "addresses": {"generator": {"ipv4": "198.51.100.3"}, "victim": {"ipv4": "198.51.100.2"}}}
        rows = [row(1, "198.51.100.3", "198.51.100.2"), row(2, "198.51.100.2", "198.51.100.3")]
        who = trace_doc.who_is_who("attack.pcap", prov, {"roles": {}}, self.MISSION, rows)
        self.assertIsNone(who["nat"])
        self.assertIsNone(trace_doc.nat_summary(prov))
        text = "\n".join(trace_doc.who_section(who))
        self.assertNotIn("Address translation", text)
        self.assertNotIn("NAT", text)


class MechanismAndMission(unittest.TestCase):
    def test_roles_name_the_gateway_address_where_it_appears(self):
        roles = trace_doc.read_mechanism(LAB)["roles"]
        for trace in ("attack.pcap", "benign.pcap", "attack-scan.pcap"):
            self.assertIn(("NAT gateway", GW_IN), roles[trace])
        self.assertNotIn(GW_IN, dict(roles["attack-one-to-one.pcap"]).values())

    def test_mermaid_blocks_pass_the_repo_lint(self):
        mech = trace_doc.read_mechanism(LAB)
        self.assertGreaterEqual(len(mech["blocks"]), 5)
        for _section, lines in mech["blocks"]:
            self.assertEqual(trace_doc.mermaid_lint(lines), [])

    def test_mission_has_a_traces_line_per_expectation_and_its_standards_are_cited(self):
        mission = trace_doc.read_mission(LAB)
        self.assertEqual(sorted(mission["traces"]), sorted(expectations()["traces"]))
        std = trace_doc.parse_standards(mission["fields"]["Standards"])
        refs = trace_doc.read_mechanism(LAB)["refs"]
        self.assertEqual([e["id"] for e in std["items"] if not trace_doc.std_cited(e, refs)], [])
        self.assertLessEqual({"CWE-307", "CAPEC-49", "T1110.001", "T1046"}, {e["id"] for e in std["items"]})

    def test_knob_to_expect_coupling_is_documented(self):
        for doc in (read("mission.md"), read("docker-compose.yml"), read("mechanism.md")):
            self.assertIn("expect.json", doc)
            self.assertIn("INSIDE_HOSTS", doc)


if __name__ == "__main__":
    unittest.main()
