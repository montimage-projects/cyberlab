"""Static contracts of the baseline-then-deviation cyberlab templates (issue #32).

Run from the repo root: python3 -m unittest discover -s tests
These tests read template files only; live capture behavior is checked by cyberlab on Docker.
"""
import importlib.util
import json
import os
import subprocess
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LABS = os.path.join(ROOT, "skills", "cyberlab", "assets", "labs")
ARP_LAB = os.path.join(LABS, "arp-binding-baseline")
MULTI_LAB = os.path.join(LABS, "multi-client-baseline")
sys.path.insert(0, os.path.join(ROOT, "skills", "cyberlab", "scripts"))
import trace_doc

spec = importlib.util.spec_from_file_location("baseline_client_issue32", os.path.join(MULTI_LAB, "baseline_client.py"))
baseline_client = importlib.util.module_from_spec(spec)
spec.loader.exec_module(baseline_client)


def read(lab, name):
    with open(os.path.join(lab, name), encoding="utf-8") as fh:
        return fh.read()


def expectations(lab):
    with open(os.path.join(lab, "expect.json"), encoding="utf-8") as fh:
        return json.load(fh)["traces"]


class ArpBindingCompose(unittest.TestCase):
    def setUp(self):
        self.compose = read(ARP_LAB, "docker-compose.yml")

    def test_roles_timing_and_distinct_test_net_subnet(self):
        for text in ("victim:", "peer:", "generator:", "capture:"):
            self.assertIn(f"  {text}", self.compose.splitlines())
        for text in ("192.0.2.10", "192.0.2.20", "192.0.2.30", "192.0.2.0/25"):
            self.assertIn(text, self.compose)
        self.assertIn('DIRECT_SECONDS: "${DIRECT_SECONDS:-8}"', self.compose)
        self.assertIn('RELAY_SECONDS: "${RELAY_SECONDS:-8}"', self.compose)
        self.assertIn('STREAM_SECONDS: "${STREAM_SECONDS:-20}"', self.compose)

    def test_capture_filter_keeps_protocols_and_excludes_unfixed_source_macs(self):
        self.assertIn('network_mode: "service:victim"', self.compose)
        for token in ("- arp", "- icmp", "- udp", "- ether"):
            self.assertIn(token, self.compose)
        for mac in ("02:00:00:00:00:10", "02:00:00:00:00:20", "02:00:00:00:00:30"):
            self.assertIn(mac, self.compose)
        self.assertNotIn("sh -c", self.compose)

    def test_isolation_policy_is_not_relaxed(self):
        for forbidden in ("sysctls:", "privileged:", "network_mode: host", "ports:"):
            self.assertNotIn(forbidden, self.compose)
        self.assertIn("internal: true", self.compose)
        self.assertIn('com.docker.network.bridge.inhibit_ipv4: "true"', self.compose)
        self.assertIn("cap_add: [NET_RAW, NET_ADMIN]", self.compose)


class ArpBindingExpectations(unittest.TestCase):
    def setUp(self):
        self.expect = expectations(ARP_LAB)

    def test_learning_window_boundary_is_checked(self):
        attack = self.expect["attack.pcap"]
        pre_spoof = next(row for row in attack if "frame.time_relative < 8" in row["filter"] and "arp.src.hw_mac == 02:00:00:00:00:30" in row["filter"])
        post_spoof = next(row for row in attack if "frame.time_relative >= 8" in row["filter"] and "arp.src.hw_mac == 02:00:00:00:00:30" in row["filter"])
        self.assertEqual(pre_spoof["max"], 0)
        self.assertGreaterEqual(post_spoof["min"], 1)

    def test_positive_baseline_and_benign_continuation(self):
        for trace in ("attack.pcap", "benign.pcap"):
            baseline = next(row for row in self.expect[trace] if row["filter"] == "frame.time_relative < 8 && udp.port == 5000")
            self.assertGreaterEqual(baseline["min"], 10)
            self.assertEqual(baseline["endpoints"], 2)
        continuation = next(row for row in self.expect["benign.pcap"] if row["filter"] == "frame.time_relative >= 8 && udp.port == 5000")
        self.assertGreaterEqual(continuation["min"], 10)

    def test_benign_twin_has_no_binding_deviation(self):
        benign = self.expect["benign.pcap"]
        spoof = next(row for row in benign if row["filter"].startswith("arp.opcode"))
        relay = next(row for row in benign if row["filter"].startswith("ip.src =="))
        self.assertEqual(spoof["max"], 0)
        self.assertEqual(relay["max"], 0)

    def test_kernel_forwarding_is_blocked_and_checked(self):
        script = read(ARP_LAB, "arp_mitm.py")
        for token in ('"FORWARD", "-p", "udp", "-s", PEER_IP, "-d", VICTIM_IP', '"FORWARD", "-p", "udp", "-s", VICTIM_IP, "-d", PEER_IP', "relay_ip.chksum = None", "relay_ip[UDP].chksum = None"):
            self.assertIn(token, script)
        attack = self.expect["attack.pcap"]
        kernel = next(row for row in attack if row["filter"].endswith("ip.ttl < 64"))
        self.assertEqual(kernel["max"], 0)


class MultiClientCompose(unittest.TestCase):
    def setUp(self):
        self.compose = read(MULTI_LAB, "docker-compose.yml")

    def test_victim_generator_and_two_benign_clients(self):
        for service in ("victim:", "generator:", "client-a:", "client-b:", "capture:"):
            self.assertIn(f"  {service}", self.compose.splitlines())
        for text in ("192.0.2.140", "192.0.2.141", "192.0.2.142", "192.0.2.143", "192.0.2.128/25"):
            self.assertIn(text, self.compose)

    def test_long_duration_environment_is_passed_without_changed_default(self):
        self.assertEqual(self.compose.count('LEARN_SECONDS: "${LEARN_SECONDS:-8}"'), 3)
        self.assertEqual(self.compose.count('DEVIATION_SECONDS: "${DEVIATION_SECONDS:-8}"'), 3)

    def test_capture_includes_both_victim_ports_and_policy_stays_internal(self):
        self.assertIn("tcp port 80 or tcp port 8080 or icmp", self.compose)
        for forbidden in ("sysctls:", "privileged:", "network_mode: host", "ports:"):
            self.assertNotIn(forbidden, self.compose)
        self.assertIn("internal: true", self.compose)
        self.assertIn('com.docker.network.bridge.inhibit_ipv4: "true"', self.compose)


class MultiClientExpectations(unittest.TestCase):
    def setUp(self):
        self.expect = expectations(MULTI_LAB)

    def test_modes_cover_both_deviations_and_benign_twins(self):
        self.assertEqual(sorted(self.expect), ["new-port-benign.pcap", "new-port.pcap", "rate-spike-benign.pcap", "rate-spike.pcap"])

    def test_new_port_boundary_and_benign_twin(self):
        attack = self.expect["new-port.pcap"]
        pre = next(row for row in attack if row["filter"] == "frame.time_relative < 8 && tcp.dstport == 8080")
        post = next(row for row in attack if "frame.time_relative >= 8" in row["filter"] and "tcp.dstport == 8080" in row["filter"])
        benign = next(row for row in self.expect["new-port-benign.pcap"] if row["filter"] == "tcp.dstport == 8080")
        self.assertEqual(pre["max"], 0)
        self.assertIn("http.request", post["filter"])
        self.assertGreaterEqual(post["min"], 3)
        self.assertEqual(benign["max"], 0)

    def test_rate_windows_compare_the_same_generator_rate_width(self):
        attack = self.expect["rate-spike.pcap"]
        benign = self.expect["rate-spike-benign.pcap"]
        low = next(row for row in attack if "frame.time_relative < 8" in row["filter"] and row.get("window") == 5)
        high = next(row for row in attack if "frame.time_relative >= 8" in row["filter"] and row.get("window") == 5)
        twin = next(row for row in benign if row.get("window") == 5)
        self.assertLessEqual(low["max"], 13)
        self.assertGreaterEqual(high["min"], 18)
        self.assertEqual(twin["window"], 5)
        self.assertLessEqual(twin["max"], low["max"])

    def test_every_trace_requires_two_benign_hosts_besides_generator(self):
        for trace, rows in self.expect.items():
            with self.subTest(trace=trace):
                baseline = next(row for row in rows if row["filter"] == "frame.time_relative < 8 && http.request && tcp.dstport == 80")
                self.assertEqual(baseline["endpoints"], 3)

    def test_every_trace_requires_victim_responses_and_late_baseline(self):
        for trace, rows in self.expect.items():
            with self.subTest(trace=trace):
                response = next(row for row in rows if row["filter"] == "frame.time_relative < 8 && http.response.code == 200 && ip.src == 192.0.2.140")
                self.assertGreaterEqual(response["min"], 4)
                late = next(row for row in rows if row["filter"] == "frame.time_relative >= 15 && http.request && tcp.dstport == 80")
                self.assertEqual(late["endpoints"], 3)

    def test_http_get_requires_an_http_200_response(self):
        class FakeSocket:
            def __init__(self, payload):
                self.payload = payload
            def __enter__(self):
                return self
            def __exit__(self, *_args):
                return False
            def settimeout(self, _seconds):
                pass
            def sendall(self, _request):
                pass
            def recv(self, _size):
                payload, self.payload = self.payload, b""
                return payload

        for payload, expected in ((b"HTTP/1.1 200 OK\r\n\r\nok\n", True), (b"", False), (b"not-http", False)):
            with self.subTest(payload=payload), mock.patch.object(baseline_client.socket, "create_connection", return_value=FakeSocket(payload)):
                self.assertIs(baseline_client.http_get("victim", 80), expected)


class ScriptsAndDocumentation(unittest.TestCase):
    def test_unknown_multi_client_mode_exits_nonzero(self):
        script = os.path.join(MULTI_LAB, "baseline_client.py")
        proc = subprocess.run([sys.executable, script, "victim", "not-a-mode", "generator"], capture_output=True, text=True, timeout=5)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage: baseline_client.py", proc.stderr)

    def test_unknown_arp_mode_exits_nonzero(self):
        script = os.path.join(ARP_LAB, "arp_mitm.py")
        proc = subprocess.run([sys.executable, script, "not-a-mode"], capture_output=True, text=True, timeout=5)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage: arp_mitm.py attack|benign", proc.stderr)

    def test_missions_state_the_learning_window_on_trace_lines(self):
        for lab in (ARP_LAB, MULTI_LAB):
            with self.subTest(lab=lab):
                mission = read(lab, "mission.md")
                trace_lines = [line for line in mission.splitlines() if line.startswith("- Traces:")]
                self.assertGreaterEqual(len(trace_lines), 2)
                for line in trace_lines:
                    self.assertIn("8-second learning window", line)
        arp_mission = read(ARP_LAB, "mission.md")
        standards = next(line for line in arp_mission.splitlines() if line.startswith("- Standards:"))
        self.assertNotIn("CAPEC-94 / ATT&CK", standards)
        self.assertIn("CAPEC-94 Adversary in the Middle", standards)
        self.assertIn("ATT&CK T1557.002 Adversary-in-the-Middle: ARP Cache Poisoning", standards)

    def test_mermaid_blocks_pass_the_repo_lint(self):
        for lab in (ARP_LAB, MULTI_LAB):
            with self.subTest(lab=lab):
                mech = trace_doc.read_mechanism(lab)
                self.assertTrue(mech["found"])
                self.assertGreaterEqual(len(mech["blocks"]), 3)
                for _section, lines in mech["blocks"]:
                    self.assertEqual(trace_doc.mermaid_lint(lines), [])

    def test_reference_shape_timeout_docs_and_eval_id(self):
        mission_ref = read(os.path.join(ROOT, "skills", "cyberlab", "references"), "mission.md")
        self.assertIn("**Baseline then deviation**", mission_ref)
        self.assertIn("frame.time_relative", mission_ref)
        skill = read(os.path.join(ROOT, "skills", "cyberlab"), "SKILL.md")
        self.assertIn("CYBERLAB_TIMEOUT=600 $S/cyberlab run <lab> <mode>", skill)
        with open(os.path.join(ROOT, "skills", "cyberlab", "evals", "evals.json"), encoding="utf-8") as fh:
            ids = [row["id"] for row in json.load(fh)["evals"]]
        self.assertIn(18, ids)


if __name__ == "__main__":
    unittest.main()
