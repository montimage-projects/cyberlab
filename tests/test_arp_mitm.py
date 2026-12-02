"""Static contracts of the arp-mitm lab template (issue #31).

Run from the repo root: python3 -m unittest discover -s tests
These tests read the template files only; the live capture behavior is checked by cyberlab on Docker."""
import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB = os.path.join(ROOT, "skills", "cyberlab", "assets", "labs", "arp-mitm")
sys.path.insert(0, LAB)
sys.path.insert(0, os.path.join(ROOT, "skills", "cyberlab", "scripts"))
import arp_mitm
import trace_doc

VICTIM_IP, PEER_IP = "203.0.113.10", "203.0.113.20"
VICTIM_MAC, PEER_MAC, ATTACKER_MAC = "02:00:00:00:00:10", "02:00:00:00:00:20", "02:00:00:00:00:30"


def read(name):
    with open(os.path.join(LAB, name), encoding="utf-8") as fh:
        return fh.read()


class ComposeContract(unittest.TestCase):
    def setUp(self):
        self.compose = read("docker-compose.yml")

    def test_three_role_services_and_capture(self):
        lines = self.compose.splitlines()
        for service in ("victim:", "peer:", "generator:", "capture:"):
            self.assertIn(f"  {service}", lines)
        for pinned in ("203.0.113.10", "203.0.113.20", "203.0.113.30", "203.0.113.0/24"):
            self.assertIn(pinned, self.compose)

    def test_isolation_policy_is_not_relaxed(self):
        for forbidden in ("sysctls:", "privileged:", "network_mode: host", "ports:"):
            self.assertNotIn(forbidden, self.compose)
        self.assertIn("internal: true", self.compose)
        self.assertIn('com.docker.network.bridge.inhibit_ipv4: "true"', self.compose)
        self.assertIn("cap_add: [NET_RAW, NET_ADMIN]", self.compose)
        self.assertIn("build: ./generator-image", self.compose)

    def test_capture_vantage_and_filter_cover_arp_and_udp(self):
        self.assertIn('network_mode: "service:victim"', self.compose)
        self.assertIn("arp or udp port 5000 or icmp", self.compose)


class Expectations(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(LAB, "expect.json"), encoding="utf-8") as fh:
            self.expect = json.load(fh)["traces"]

    def test_modes_match_the_acceptance_criteria(self):
        self.assertEqual(sorted(self.expect), ["attack.pcap", "benign.pcap"])

    def test_attack_and_benign_spoof_markers_are_paired(self):
        attack = {row["filter"]: row for row in self.expect["attack.pcap"]}
        benign = {row["filter"]: row for row in self.expect["benign.pcap"]}
        arp_filter = next(f for f in attack if f.startswith("arp.opcode"))
        relay_filter = next(f for f in attack if f.startswith("ip.src == 203.0.113.20"))
        self.assertIn(ATTACKER_MAC, arp_filter)
        self.assertIn(ATTACKER_MAC, relay_filter)
        self.assertGreaterEqual(attack[arp_filter]["min"], 1)
        self.assertGreaterEqual(attack[relay_filter]["min"], 5)
        self.assertEqual(benign[arp_filter]["max"], 0)
        self.assertEqual(benign[relay_filter]["max"], 0)

    def test_victim_peer_exchange_is_required_in_both_modes(self):
        for trace in ("attack.pcap", "benign.pcap"):
            exchange = next(row for row in self.expect[trace] if row["filter"] == "udp.port == 5000")
            self.assertGreaterEqual(exchange["min"], 10)
            self.assertEqual(exchange["endpoints"], 2)

    def test_same_attacker_probe_is_required_in_both_modes(self):
        probe = "icmp.type == 8 && ip.src == 203.0.113.30 && ip.dst == 203.0.113.10"
        for trace in ("attack.pcap", "benign.pcap"):
            row = next(row for row in self.expect[trace] if row["filter"] == probe)
            self.assertGreaterEqual(row["min"], 1)


class Mechanism(unittest.TestCase):
    def test_roles_lines_name_all_three_hosts_and_parse(self):
        mech = trace_doc.read_mechanism(LAB)
        self.assertTrue(mech["found"])
        attack = dict(mech["roles"].get("attack.pcap", []))
        benign = dict(mech["roles"].get("benign.pcap", []))
        self.assertEqual(attack, {"Victim": "203.0.113.10", "Peer": "203.0.113.20", "Attacker": "203.0.113.30"})
        self.assertEqual(benign, {"Victim": "203.0.113.10", "Peer": "203.0.113.20", "Attacker": "203.0.113.30"})

    def test_mermaid_blocks_pass_the_repo_lint(self):
        mech = trace_doc.read_mechanism(LAB)
        self.assertGreaterEqual(len(mech["blocks"]), 3)
        for _section, lines in mech["blocks"]:
            self.assertEqual(trace_doc.mermaid_lint(lines), [])

    def test_source_checked_standards_are_referenced(self):
        text = read("mechanism.md")
        self.assertIn("T1557.002: Adversary-in-the-Middle: ARP Cache Poisoning", text)
        self.assertIn("CAPEC-94: Adversary in the Middle (AiTM)", text)


class ModeContract(unittest.TestCase):
    def test_unknown_mode_exits_nonzero_before_scapy_is_needed(self):
        script = os.path.join(LAB, "arp_mitm.py")
        proc = subprocess.run([sys.executable, script, "not-a-mode"], capture_output=True, text=True, timeout=5)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage: arp_mitm.py attack|benign", proc.stderr)


class RelayDecision(unittest.TestCase):
    def test_only_poisoned_victim_peer_frames_are_relayed(self):
        self.assertEqual(arp_mitm.relay_endpoint(PEER_IP, VICTIM_IP, PEER_MAC, ATTACKER_MAC),
                         (VICTIM_MAC, "peer-to-victim"))
        self.assertEqual(arp_mitm.relay_endpoint(VICTIM_IP, PEER_IP, VICTIM_MAC, ATTACKER_MAC),
                         (PEER_MAC, "victim-to-peer"))
        for args in (
            (PEER_IP, VICTIM_IP, PEER_MAC, PEER_MAC),
            (PEER_IP, VICTIM_IP, ATTACKER_MAC, ATTACKER_MAC),
            (VICTIM_IP, VICTIM_IP, VICTIM_MAC, ATTACKER_MAC),
        ):
            with self.subTest(args=args):
                self.assertIsNone(arp_mitm.relay_endpoint(*args))


class Documentation(unittest.TestCase):
    def test_template_table_mentions_userspace_relaying(self):
        with open(os.path.join(ROOT, "skills", "cyberlab", "references", "lab-authoring.md"), encoding="utf-8") as fh:
            text = fh.read()
        row = next((line for line in text.splitlines() if line.startswith("| `arp-mitm` |")), "")
        self.assertIn("attack, benign", row)
        self.assertIn("userspace", row.lower())
        self.assertIn("relay", row.lower())


if __name__ == "__main__":
    unittest.main()
