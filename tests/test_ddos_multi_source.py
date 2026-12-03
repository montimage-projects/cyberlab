"""Static and unit checks for the ddos-multi-source multi-attacker lab (issue #52).

Run from the repo root: python3 -m unittest discover -s tests
These tests never send traffic or start Docker; the live capture is checked by cyberlab on dgx-spark.
"""
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB = os.path.join(ROOT, "skills", "cyberlab", "assets", "labs", "ddos-multi-source")
SCRIPTS = os.path.join(ROOT, "skills", "cyberlab", "scripts")
POLICY = os.path.join(SCRIPTS, "lab_policy.py")
INHIBIT = "com.docker.network.bridge.inhibit_ipv4"
SUBNET = "198.51.100.0/27"
VICTIM = "198.51.100.2"
K = 80   # ATTACK_RATE(8) * ATTACK_SECONDS(10); keep in sync with docker-compose.yml defaults
sys.path.insert(0, SCRIPTS)
import trace_doc

flood_spec = importlib.util.spec_from_file_location("ddos_flood_issue52", os.path.join(LAB, "flood.py"))
flood = importlib.util.module_from_spec(flood_spec)
flood_spec.loader.exec_module(flood)


def read(name):
    with open(os.path.join(LAB, name), encoding="utf-8") as fh:
        return fh.read()


def expectations():
    with open(os.path.join(LAB, "expect.json"), encoding="utf-8") as fh:
        return json.load(fh)


def resolved_compose():
    """A hand-built docker compose config --format json for this lab, as the policy sees it on dgx."""
    name = "cyberlab-ddos-multi-source"
    bind = lambda src, tgt: {"type": "bind", "source": os.path.join(LAB, src), "target": tgt,
                             "read_only": True, "bind": {"create_host_path": True}}
    coord = {"type": "volume", "source": "coord", "target": "/coord", "volume": {}}
    net = lambda ip: {"lab": {"ipv4_address": ip}}
    services = {
        "victim": {"image": "nginx:1.27-alpine", "networks": net(VICTIM),
                   "volumes": [bind("nginx.conf", "/etc/nginx/conf.d/default.conf")]},
        "capture": {"image": "cyberlab/tools:local", "network_mode": "service:victim",
                    "command": ["tcpdump", "-Z", "root", "-i", "eth0", "-B", "32768",
                                "--immediate-mode", "-U", "-w", "/cap/attack.pcap",
                                "tcp", "port", "80", "or", "icmp"]},
        "generator": {"image": "python:3.12-slim", "networks": net("198.51.100.3"),
                      "depends_on": {"victim": {"condition": "service_started"},
                                     "capture": {"condition": "service_healthy"}},
                      "environment": ["ATTACKER_COUNT=10", "ATTACK_SECONDS=10"],
                      "volumes": [bind("flood.py", "/lab/flood.py"), coord],
                      "command": ["python", "/lab/flood.py", "coordinate", "attack", "10"]},
    }
    for i in range(1, 11):
        services["attacker-%d" % i] = {
            "image": "python:3.12-slim", "networks": net("198.51.100.%d" % (9 + i)),
            "depends_on": {"victim": {"condition": "service_started"},
                           "capture": {"condition": "service_healthy"}},
            "environment": ["ATTACKERS=10", "ATTACK_RATE=8", "JITTER=0.3", "ATTACK_SECONDS=10"],
            "volumes": [bind("flood.py", "/lab/flood.py"), coord],
            "command": ["python", "/lab/flood.py", "source", "attack", "victim", "attacker-%d" % i, str(i)]}
    return {"name": name,
            "networks": {"lab": {"name": name + "_lab", "driver": "bridge", "internal": True,
                                 "driver_opts": {INHIBIT: "true"},
                                 "ipam": {"config": [{"subnet": SUBNET}]}}},
            "volumes": {"coord": {"name": name + "_coord"}},
            "services": services}


class IsolationPolicy(unittest.TestCase):
    def test_resolved_compose_passes_the_isolation_policy(self):
        p = subprocess.run([sys.executable, POLICY, "--lab-dir", LAB, "--runner",
                            "--tools-image", "cyberlab/tools:local"],
                           input=json.dumps(resolved_compose()), capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("RESULT PASS isolation policy", p.stdout)
        self.assertIn("runner services generator, capture", p.stdout)

    def test_compose_stays_internal_and_pins_no_mac(self):
        compose = read("docker-compose.yml")
        self.assertIn("internal: true", compose)
        self.assertIn(INHIBIT + ': "true"', compose)
        self.assertNotIn("mac_address", compose)
        for forbidden in ("sysctls:", "privileged:", "network_mode: host", "ports:"):
            self.assertNotIn(forbidden, compose)


class Topology(unittest.TestCase):
    def setUp(self):
        self.compose = read("docker-compose.yml")

    def test_ten_attacker_sources_pinned_to_distinct_slash27_hosts(self):
        import ipaddress
        subnet = ipaddress.ip_network(SUBNET)
        seen = set()
        for i in range(1, 11):
            ip = "198.51.100.%d" % (9 + i)
            self.assertIn("  attacker-%d:" % i, self.compose.splitlines())
            self.assertIn("ipv4_address: " + ip, self.compose)
            addr = ipaddress.ip_address(ip)
            self.assertIn(addr, subnet)
            self.assertNotIn(addr, (subnet.network_address, subnet.broadcast_address))
            self.assertNotIn(ip, seen)
            seen.add(ip)
        self.assertEqual(len(seen), 10)

    def test_victim_generator_and_capture_present_and_pinned(self):
        for service in ("victim:", "generator:", "capture:"):
            self.assertIn("  " + service, self.compose.splitlines())
        self.assertIn("ipv4_address: " + VICTIM, self.compose)
        self.assertIn("ipv4_address: 198.51.100.3", self.compose)
        self.assertIn('network_mode: "service:victim"', self.compose)
        self.assertIn("tcp port 80 or icmp", self.compose)

    def test_per_source_rate_knobs_are_env_with_defaults(self):
        self.assertEqual(self.compose.count('ATTACK_RATE: "${ATTACK_RATE:-8}"'), 10)
        self.assertEqual(self.compose.count('JITTER: "${JITTER:-0.3}"'), 10)
        # ATTACK_SECONDS is set on the 10 attackers and the generator (its wait timeout uses it)
        self.assertEqual(self.compose.count('ATTACK_SECONDS: "${ATTACK_SECONDS:-10}"'), 11)
        self.assertEqual(self.compose.count('ATTACKERS: "${ATTACKERS:-10}"'), 10)


class Expectations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.expect = expectations()

    def test_max_frames_sized_for_the_flood(self):
        self.assertGreaterEqual(self.expect["max_frames"], 10 * K * 10)

    def test_attack_requires_per_source_count_and_ten_endpoints(self):
        attack = self.expect["traces"]["attack.pcap"]
        syn = "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==" + VICTIM
        primary = next(e for e in attack if e["filter"] == syn and e.get("per") == "ip.src")
        self.assertEqual(primary["min"], K)
        self.assertEqual(primary["endpoints"], 10)
        self.assertNotIn("window", primary)   # verify.py forbids per with window/distinct
        self.assertNotIn("distinct", primary)
        guard = next(e for e in attack if e["filter"] == syn and e.get("distinct") == "ip.src")
        self.assertGreaterEqual(guard["min"], 10)

    def test_attack_subnet_guard_blocks_any_source_outside_the_lab(self):
        attack = self.expect["traces"]["attack.pcap"]
        guard = next(e for e in attack if "!(ip.src==198.51.100.0/27)" in e["filter"])
        self.assertEqual(guard["max"], 0)

    def test_attack_has_a_positive_victim_response_expectation(self):
        attack = self.expect["traces"]["attack.pcap"]
        self.assertTrue(any(e.get("min", 0) >= 1 and "http.response.code==200" in e["filter"]
                            and "ip.src==" + VICTIM in e["filter"] for e in attack))

    def test_benign_stays_single_source_and_below_threshold(self):
        benign = self.expect["traces"]["benign.pcap"]
        self.assertTrue(any(e.get("min", 0) >= 1 and "http.request" in e["filter"] for e in benign))
        syn = "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==" + VICTIM
        distinct = next(e for e in benign if e["filter"] == syn and e.get("distinct") == "ip.src")
        self.assertEqual(distinct["max"], 1)
        per = next(e for e in benign if e["filter"] == syn and e.get("per") == "ip.src")
        self.assertLess(per["max"], K)

    def test_expect_endpoints_match_compose_attackers_default(self):
        import re
        compose = read("docker-compose.yml")
        attackers = int(re.search(r"ATTACKERS:-(\d+)", compose).group(1))
        syn = "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==" + VICTIM
        attack = self.expect["traces"]["attack.pcap"]
        primary = next(e for e in attack if e["filter"] == syn and e.get("per") == "ip.src")
        distinct = next(e for e in attack if e["filter"] == syn and e.get("distinct") == "ip.src")
        self.assertEqual(primary["endpoints"], attackers)
        self.assertEqual(distinct["min"], attackers)
        rate = float(re.search(r"ATTACK_RATE:-(\d+(?:\.\d+)?)", compose).group(1))
        seconds = float(re.search(r"ATTACK_SECONDS:-(\d+(?:\.\d+)?)", compose).group(1))
        self.assertEqual(K, round(rate * seconds))   # the module constant tracks the compose defaults

    def test_knob_to_expect_coupling_is_documented(self):
        for doc in (read("mission.md"), read("docker-compose.yml")):
            self.assertIn("expect.json", doc)
            self.assertIn("round(ATTACK_RATE", doc)   # the per-source min formula
            self.assertIn("ATTACKERS", doc)

    def test_expect_min_matches_compose_rate_times_duration(self):
        compose = read("docker-compose.yml")
        import re
        rate = float(re.search(r"ATTACK_RATE:-(\d+(?:\.\d+)?)", compose).group(1))
        seconds = float(re.search(r"ATTACK_SECONDS:-(\d+(?:\.\d+)?)", compose).group(1))
        primary = next(e for e in self.expect["traces"]["attack.pcap"] if e.get("per") == "ip.src")
        self.assertEqual(primary["min"], round(rate * seconds))


class FloodScript(unittest.TestCase):
    def test_schedule_count_is_fixed_regardless_of_jitter(self):
        for rate, seconds in ((5, 10), (8, 5), (4, 7)):
            k = round(rate * seconds)
            self.assertEqual(len(flood.schedule(rate, seconds, 0.0, "attacker-1")), k)
            self.assertEqual(len(flood.schedule(rate, seconds, 0.9, "attacker-1")), k)

    def test_jitter_changes_only_the_spacing_not_the_count(self):
        flat = flood.schedule(5, 10, 0.0, "attacker-3")
        jittered = flood.schedule(5, 10, 0.5, "attacker-3")
        self.assertEqual(len(flat), len(jittered))
        self.assertTrue(all(abs(d - 0.2) < 1e-9 for d in flat))   # base spacing 1/rate, no jitter
        self.assertNotEqual(flat, jittered)                       # jitter perturbs the spacing

    def test_idle_source_writes_its_done_file_and_no_failure(self):
        with tempfile.TemporaryDirectory() as coord, \
                mock.patch.object(flood, "COORD_DIR", coord), \
                mock.patch.object(flood.time, "sleep", lambda *_a: None), \
                mock.patch.dict(os.environ, {"ATTACKERS": "2"}):
            # index 9 is above ATTACKERS=2 -> idle, opens no socket, still signals done
            rc = flood.run_source("attack", "victim", "attacker-9", 9)
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.exists(os.path.join(coord, "attacker-9.done")))
            self.assertFalse(os.path.exists(os.path.join(coord, "attacker-9.fail")))

    def test_failure_writes_both_fail_and_done_markers(self):
        with tempfile.TemporaryDirectory() as coord, \
                mock.patch.object(flood, "COORD_DIR", coord), \
                mock.patch.object(flood.time, "sleep", lambda *_a: None), \
                mock.patch.dict(os.environ, {"ATTACKERS": "10"}), \
                mock.patch.object(flood, "schedule", side_effect=RuntimeError("boom")):
            rc = flood.run_source("attack", "victim", "attacker-1", 1)
            self.assertEqual(rc, 1)
            self.assertTrue(os.path.exists(os.path.join(coord, "attacker-1.done")))
            self.assertTrue(os.path.exists(os.path.join(coord, "attacker-1.fail")))

    def test_coordinator_passes_when_every_attacker_is_done(self):
        with tempfile.TemporaryDirectory() as coord, \
                mock.patch.object(flood, "COORD_DIR", coord), \
                mock.patch.object(flood.time, "sleep", lambda *_a: None):
            for i in range(1, 4):
                open(os.path.join(coord, "attacker-%d.done" % i), "w").close()
            self.assertEqual(flood.run_coordinate("attack", 3), 0)

    def test_coordinator_fails_fast_on_a_failure_marker(self):
        with tempfile.TemporaryDirectory() as coord, \
                mock.patch.object(flood, "COORD_DIR", coord), \
                mock.patch.object(flood.time, "sleep", lambda *_a: None):
            open(os.path.join(coord, "attacker-2.fail"), "w").close()
            self.assertEqual(flood.run_coordinate("attack", 3), 1)

    def test_coordinator_times_out_naming_the_missing_attacker(self):
        with tempfile.TemporaryDirectory() as coord, \
                mock.patch.object(flood, "COORD_DIR", coord), \
                mock.patch.object(flood.time, "sleep", lambda *_a: None), \
                mock.patch.object(flood.time, "time", side_effect=[0.0, 5000.0]):
            self.assertEqual(flood.run_coordinate("attack", 2), 1)

    def test_unknown_role_exits_nonzero(self):
        self.assertEqual(flood.main(["bogus"]), 2)


KNOBS = ("ATTACKERS", "ATTACK_RATE", "ATTACK_SECONDS", "JITTER")


class RunSource(unittest.TestCase):
    """run_source paths with http_get and sleeps mocked: no socket is ever opened."""

    def run_source(self, mode, name, index, env, results):
        calls = []

        def fake_get(host, *_a, **_k):
            calls.append(host)
            return next(results)

        with tempfile.TemporaryDirectory() as coord, \
                mock.patch.object(flood, "COORD_DIR", coord), \
                mock.patch.object(flood.time, "sleep", lambda *_a: None), \
                mock.patch.object(flood, "http_get", side_effect=fake_get), \
                mock.patch.dict(os.environ, {}, clear=False):
            for key in KNOBS:
                os.environ.pop(key, None)
            os.environ.update(env)
            rc = flood.run_source(mode, "victim", name, index)
            markers = {m: os.path.exists(os.path.join(coord, name + "." + m)) for m in ("done", "fail")}
        return rc, len(calls), markers

    def test_attack_opens_exactly_k_connections_and_signals_done(self):
        rc, n, markers = self.run_source("attack", "attacker-1", 1,
                                         {"ATTACKERS": "10", "ATTACK_RATE": "8", "ATTACK_SECONDS": "10",
                                          "JITTER": "0.3"}, iter(lambda: True, None))
        self.assertEqual((rc, n), (0, K))
        self.assertEqual(markers, {"done": True, "fail": False})

    def test_attack_with_some_failed_connections_fails_and_writes_fail(self):
        results = iter([True, False] * K)
        rc, n, markers = self.run_source("attack", "attacker-4", 4,
                                         {"ATTACKERS": "10", "ATTACK_RATE": "8", "ATTACK_SECONDS": "10"},
                                         results)
        self.assertEqual((rc, n), (1, K))   # every scheduled connection is still attempted
        self.assertEqual(markers, {"done": True, "fail": True})

    def test_unset_knobs_default_to_the_compose_defaults(self):
        rc, n, _ = self.run_source("attack", "attacker-1", 1, {}, iter(lambda: True, None))
        self.assertEqual((rc, n), (0, K))
        with mock.patch.dict(os.environ, {}, clear=False):
            for key in KNOBS:
                os.environ.pop(key, None)
            self.assertEqual(flood.source_knobs(), (10, 8.0, 10.0, 0.3))

    def test_benign_sender_sends_five_requests(self):
        rc, n, markers = self.run_source("benign", "attacker-1", 1, {}, iter(lambda: True, None))
        self.assertEqual((rc, n), (0, 5))
        self.assertEqual(markers, {"done": True, "fail": False})

    def test_benign_sender_with_too_few_requests_fails(self):
        rc, n, markers = self.run_source("benign", "attacker-1", 1, {},
                                         iter([True, True, False, True, True]))
        self.assertEqual((rc, n), (1, 5))
        self.assertEqual(markers, {"done": True, "fail": True})

    def test_benign_non_sender_stays_idle(self):
        rc, n, markers = self.run_source("benign", "attacker-2", 2, {}, iter(lambda: True, None))
        self.assertEqual((rc, n), (0, 0))
        self.assertEqual(markers, {"done": True, "fail": False})

    def test_bad_knob_fails_the_source_instead_of_defaulting(self):
        bad = [("ATTACK_RATE", "fast"), ("ATTACK_RATE", "0"), ("ATTACK_RATE", "-3"), ("ATTACK_RATE", "nan"),
               ("ATTACK_SECONDS", "ten"), ("ATTACK_SECONDS", "0"), ("ATTACK_SECONDS", "inf"),
               ("JITTER", "lots"), ("JITTER", "1.5"), ("JITTER", "-0.1"),
               ("ATTACKERS", "many"), ("ATTACKERS", "2.5"), ("ATTACKERS", "0"), ("ATTACK_RATE", "")]
        for key, value in bad:
            with self.subTest(knob=key, value=value):
                rc, n, markers = self.run_source("attack", "attacker-1", 1, {key: value},
                                                 iter(lambda: True, None))
                self.assertEqual((rc, n), (1, 0))   # fails before any connection is opened
                self.assertEqual(markers, {"done": True, "fail": True})

    def test_coordinator_fails_on_a_bad_attack_seconds(self):
        with tempfile.TemporaryDirectory() as coord, \
                mock.patch.object(flood, "COORD_DIR", coord), \
                mock.patch.object(flood.time, "sleep", lambda *_a: None), \
                mock.patch.dict(os.environ, {"ATTACK_SECONDS": "soon"}), \
                mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(flood.run_coordinate("attack", 1), 1)

    def test_coordinator_rejects_a_bad_attacker_count(self):
        with mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(flood.main(["coordinate", "attack", "ten"]), 2)
            self.assertEqual(flood.main(["coordinate", "attack", "0"]), 2)


class ProvenanceTopology(unittest.TestCase):
    def prov(self):
        services = {"victim": {"ipv4_address": VICTIM}, "generator": {}, "capture": {}}
        for i in range(1, 11):
            services["attacker-%d" % i] = {
                "ipv4_address": "198.51.100.%d" % (9 + i),
                "environment": ["ATTACKERS=10", "ATTACK_RATE=8", "JITTER=0.3", "ATTACK_SECONDS=10"]}
        return {"services": services,
                "addresses": {"attacker-1": {"ipv4": "198.51.100.10"}, "victim": {"ipv4": VICTIM}}}

    def canned_syns(self):
        return "\n".join("%.3f\t198.51.100.%d" % (j * 0.125, 10 + i)
                         for i in range(10) for j in range(K))

    def test_topology_block_records_sources_target_rate_and_measured_rate(self):
        with mock.patch.object(trace_doc, "run", return_value=(0, self.canned_syns(), "")):
            topo = trace_doc.topology_summary(self.prov(), "lab capture", "attack.pcap", "/x.pcap")
        self.assertEqual(topo["source_count"], 10)
        self.assertEqual(len(topo["sources"]), 10)
        self.assertEqual(topo["victim"]["ipv4"], VICTIM)
        self.assertEqual(topo["target_rate_cps"], "8")
        self.assertEqual(topo["jitter"], "0.3")
        self.assertIs(topo["shared_mac"], False)
        self.assertEqual(len(topo["measured_per_source"]), 10)
        self.assertEqual(topo["measured_per_source"]["198.51.100.10"]["syns"], K)
        self.assertAlmostEqual(topo["measured_per_source"]["198.51.100.10"]["rate_cps"], 8.0, places=2)

    def test_benign_trace_records_only_the_single_sender_and_no_measured_rate(self):
        with mock.patch.object(trace_doc, "run", return_value=(0, self.canned_syns(), "")):
            topo = trace_doc.topology_summary(self.prov(), "lab capture", "benign.pcap", "/x.pcap")
        self.assertEqual(topo["source_count"], 1)
        self.assertEqual(topo["configured_source_count"], 10)
        self.assertEqual(topo["sources"], [{"service": "attacker-1", "ipv4": "198.51.100.10"}])
        self.assertNotIn("measured_per_source", topo)

    def prov_with(self, **env):
        prov = self.prov()
        for sv in prov["services"].values():
            if "environment" in sv:
                sv["environment"] = ["%s=%s" % kv for kv in
                                     dict([e.split("=", 1) for e in sv["environment"]], **env).items()]
        return prov

    def test_attack_trace_records_only_the_active_sources_below_attackers(self):
        with mock.patch.object(trace_doc, "run", return_value=(0, self.canned_syns(), "")):
            topo = trace_doc.topology_summary(self.prov_with(ATTACKERS="3"), "lab capture",
                                              "attack.pcap", "/x.pcap")
        self.assertEqual(topo["source_count"], 3)
        self.assertEqual(topo["configured_source_count"], 10)
        self.assertEqual(topo["attackers"], "3")
        self.assertEqual([s["service"] for s in topo["sources"]], ["attacker-1", "attacker-2", "attacker-3"])
        self.assertEqual(sorted(topo["measured_per_source"]),
                         ["198.51.100.10", "198.51.100.11", "198.51.100.12"])

    def test_sources_are_ordered_by_attacker_index(self):
        with mock.patch.object(trace_doc, "run", return_value=(0, "", "")):
            topo = trace_doc.topology_summary(self.prov(), "lab capture", "attack.pcap", "/x.pcap")
        self.assertEqual([s["service"] for s in topo["sources"]], ["attacker-%d" % i for i in range(1, 11)])

    def test_non_numeric_knobs_are_not_recorded_verbatim(self):
        with mock.patch.object(trace_doc, "run", return_value=(0, "", "")):
            topo = trace_doc.topology_summary(self.prov_with(ATTACK_RATE="fast", JITTER="lots",
                                                             ATTACK_SECONDS="ten", ATTACKERS="many"),
                                              "lab capture", "attack.pcap", "/x.pcap")
        self.assertIsNone(topo["target_rate_cps"])
        self.assertIsNone(topo["jitter"])
        self.assertIsNone(topo["attack_seconds"])
        self.assertIsNone(topo["attackers"])
        self.assertEqual(topo["source_count"], 10)   # an unusable ATTACKERS keeps every configured source

    def test_single_generator_lab_has_no_topology_block(self):
        plain = {"services": {"generator": {}, "victim": {}, "capture": {}}}
        self.assertIsNone(trace_doc.topology_summary(plain, "lab capture", "attack.pcap", "/x.pcap"))

    def test_measured_rate_never_raises_when_tshark_is_missing(self):
        with mock.patch.object(trace_doc, "run", side_effect=OSError("no tshark")):
            self.assertEqual(trace_doc.source_syn_rates("/x", VICTIM, ["198.51.100.10"]), {})

    def test_cmd_provenance_writes_the_topology_into_the_sidecar(self):
        with tempfile.TemporaryDirectory() as lab:
            os.mkdir(os.path.join(lab, "out"))
            with open(os.path.join(lab, "out", "attack.pcap"), "wb") as f:
                f.write(b"pcap")
            services = {"victim": {"image": "nginx:1.27-alpine",
                                   "networks": {"lab": {"ipv4_address": VICTIM}}}}
            for i in range(1, 11):
                services["attacker-%d" % i] = {
                    "image": "python:3.12-slim",
                    "networks": {"lab": {"ipv4_address": "198.51.100.%d" % (9 + i)}},
                    "environment": ["ATTACK_RATE=8", "JITTER=0.3", "ATTACK_SECONDS=10"]}
            ctx = {"lab_name": "ddos", "lab_host_dir": lab, "inspect": [], "image_ids": [],
                   "addresses": {"victim": {"ipv4": VICTIM, "ipv6": "", "mac": "02:00:00:00:00:02"}},
                   "compose": {"services": services}}
            args = type("Args", (), {"lab": lab, "trace": "attack.pcap", "origin": "lab capture",
                                     "generator": "ddos mode attack", "command": "cyberlab run <lab> attack",
                                     "version": "test", "tools_image": "cyberlab/tools:local"})()
            with mock.patch.object(trace_doc, "capinfo", return_value={"Number of packets": "1"}), \
                    mock.patch.object(trace_doc, "tool_versions", return_value="python3"), \
                    mock.patch.object(trace_doc, "run", return_value=(0, self.canned_syns(), "")), \
                    mock.patch("sys.stdin", io.StringIO(json.dumps(ctx))), mock.patch("sys.stdout"):
                trace_doc.cmd_provenance(args)
            with open(os.path.join(lab, "out", "attack.provenance.json")) as f:
                prov = json.load(f)
            self.assertEqual(prov["topology"]["source_count"], 10)
            self.assertIn("measured_per_source", prov["topology"])


class MechanismAndMission(unittest.TestCase):
    def test_roles_name_all_ten_attackers_and_the_victim(self):
        mech = trace_doc.read_mechanism(LAB)
        attack = mech["roles"].get("attack.pcap", [])
        self.assertEqual(sum(1 for role, _ in attack if role == "Attacker"), 10)
        self.assertTrue(any(role == "Victim" for role, _ in attack))
        benign = dict(mech["roles"].get("benign.pcap", []))
        self.assertEqual(benign, {"Attacker": "attacker-1", "Victim": "victim"})

    def test_mermaid_blocks_pass_the_repo_lint(self):
        mech = trace_doc.read_mechanism(LAB)
        self.assertGreaterEqual(len(mech["blocks"]), 3)
        for _section, lines in mech["blocks"]:
            self.assertEqual(trace_doc.mermaid_lint(lines), [])

    def test_mission_states_rates_are_targets_only_and_post_hoc(self):
        mission = read("mission.md")
        self.assertIn("DESIGN TARGETS ONLY", mission)
        self.assertIn("post-hoc", mission)
        trace_lines = [l for l in mission.splitlines() if l.startswith("- Traces:")]
        self.assertGreaterEqual(len(trace_lines), 2)

    def test_mechanism_cites_its_standards(self):
        refs = trace_doc.read_mechanism(LAB)["refs"]
        ids = {e["id"] for e in trace_doc.standards_in(refs)}
        self.assertLessEqual({"CWE-400", "CAPEC-125", "T1499.002"}, ids)


if __name__ == "__main__":
    unittest.main()
