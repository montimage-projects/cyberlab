"""Static contracts of the rtp-video-injection lab template (issue #40).

Run from the repo root: python3 -m unittest discover -s tests
These tests read the template files only; the live capture behavior is checked by cyberlab on Docker."""
import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB = os.path.join(ROOT, "skills", "cyberlab", "assets", "labs", "rtp-video-injection")
sys.path.insert(0, LAB)
sys.path.insert(0, os.path.join(ROOT, "skills", "cyberlab", "scripts"))
import rtp_mitm
import trace_doc

VICTIM_IP, CAMERA_IP = "192.0.2.10", "192.0.2.20"
VICTIM_MAC, CAMERA_MAC, ATTACKER_MAC = "02:00:00:00:00:10", "02:00:00:00:00:20", "02:00:00:00:00:30"
SSRC_HEX = "0x1337c0de"


def read(name):
    with open(os.path.join(LAB, name), encoding="utf-8") as fh:
        return fh.read()


class ComposeContract(unittest.TestCase):
    def setUp(self):
        self.compose = read("docker-compose.yml")

    def test_role_services_and_capture_are_present(self):
        lines = self.compose.splitlines()
        for service in ("camera:", "victim:", "generator:", "capture:"):
            self.assertIn(f"  {service}", lines)
        for pinned in ("192.0.2.10", "192.0.2.20", "192.0.2.30", "192.0.2.0/24"):
            self.assertIn(pinned, self.compose)

    def test_isolation_policy_is_not_relaxed(self):
        for forbidden in ("sysctls:", "privileged:", "network_mode: host", "ports:"):
            self.assertNotIn(forbidden, self.compose)
        self.assertIn("internal: true", self.compose)
        self.assertIn('com.docker.network.bridge.inhibit_ipv4: "true"', self.compose)
        self.assertIn("cap_add: [ NET_RAW, NET_ADMIN ]", self.compose)
        self.assertIn("build: ./generator-image", self.compose)

    def test_capture_vantage_and_filter_cover_control_media_arp_and_probe(self):
        self.assertIn("network_mode: service:victim", self.compose)
        capture_line = next(line for line in self.compose.splitlines() if "tcpdump" in line)
        for token in ("arp", "icmp", "tcp port 8554", "udp"):
            self.assertIn(token, capture_line)

    def test_camera_and_victim_use_the_generated_stream_scripts(self):
        self.assertIn("./camera-image", self.compose)
        self.assertIn("camera_rtsp_server.py", self.compose)
        self.assertIn("stream_victim.sh", self.compose)
        server = read("camera_rtsp_server.py")
        self.assertIn("videotestsrc", server)
        self.assertIn("rtph264pay", server)
        self.assertIn("SSRC = 322420958", server)
        victim = read("stream_victim.sh")
        self.assertIn("rtspsrc", victim)
        self.assertIn("protocols=udp", victim)


class Expectations(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(LAB, "expect.json"), encoding="utf-8") as fh:
            self.expect = json.load(fh)["traces"]

    def test_modes_match_the_acceptance_criteria(self):
        self.assertEqual(sorted(self.expect), ["attack.pcap", "benign.pcap"])

    def test_injected_rtp_requires_same_ssrc_discontinuity_and_attacker_mac(self):
        attack = self.expect["attack.pcap"]
        injected = next(row for row in attack if "rtp.seq >= 60000" in row["filter"])
        for token in ("rtp", SSRC_HEX, ATTACKER_MAC, "rtp.seq >= 60000"):
            self.assertIn(token, injected["filter"])
        self.assertIn(f"ip.src == {CAMERA_IP}", injected["filter"])
        self.assertIn(f"ip.dst == {VICTIM_IP}", injected["filter"])
        self.assertGreaterEqual(injected["min"], 1)

    def test_benign_stream_is_required_uninterrupted_and_injection_is_absent(self):
        benign = self.expect["benign.pcap"]
        stream = next(row for row in benign if "rtp.seq < 60000" in row["filter"])
        self.assertIn(SSRC_HEX, stream["filter"])
        self.assertGreaterEqual(stream["min"], 150)
        self.assertLessEqual(stream["gap_max"], 0.12)
        injected = next(row for row in benign if "rtp.seq >= 60000" in row["filter"])
        self.assertEqual(injected["max"], 0)
        attacker_media = next(row for row in benign if ATTACKER_MAC in row["filter"] and row["filter"].startswith("rtp"))
        self.assertEqual(attacker_media["max"], 0)

    def test_rtsp_negotiation_is_required_in_both_modes(self):
        for trace in ("attack.pcap", "benign.pcap"):
            rtsp = next(row for row in self.expect[trace] if row["filter"] == "rtsp")
            self.assertGreaterEqual(rtsp["min"], 4)
            self.assertEqual(rtsp["endpoints"], 2)

    def test_attack_and_benign_spoof_markers_are_paired(self):
        attack = {row["filter"]: row for row in self.expect["attack.pcap"]}
        benign = {row["filter"]: row for row in self.expect["benign.pcap"]}
        arp_filter = next(f for f in attack if f.startswith("arp.opcode"))
        relay_filter = next(f for f in attack if "rtp.seq < 60000" in f and ATTACKER_MAC in f)
        self.assertIn(ATTACKER_MAC, arp_filter)
        self.assertGreaterEqual(attack[arp_filter]["min"], 1)
        self.assertGreaterEqual(attack[relay_filter]["min"], 30)
        self.assertEqual(benign[arp_filter]["max"], 0)

    def test_same_attacker_probe_is_required_in_both_modes(self):
        probe = "icmp.type == 8 && ip.src == 192.0.2.30 && ip.dst == 192.0.2.10"
        for trace in ("attack.pcap", "benign.pcap"):
            row = next(row for row in self.expect[trace] if row["filter"] == probe)
            self.assertGreaterEqual(row["min"], 1)


class Mechanism(unittest.TestCase):
    def test_roles_lines_name_all_three_hosts_and_parse(self):
        mech = trace_doc.read_mechanism(LAB)
        self.assertTrue(mech["found"])
        attack = dict(mech["roles"].get("attack.pcap", []))
        benign = dict(mech["roles"].get("benign.pcap", []))
        expected = {"Victim": VICTIM_IP, "Camera": CAMERA_IP, "Attacker": "192.0.2.30"}
        self.assertEqual(attack, expected)
        self.assertEqual(benign, expected)

    def test_mermaid_blocks_pass_the_repo_lint(self):
        mech = trace_doc.read_mechanism(LAB)
        self.assertGreaterEqual(len(mech["blocks"]), 3)
        for _section, lines in mech["blocks"]:
            self.assertEqual(trace_doc.mermaid_lint(lines), [])

    def test_source_checked_standards_and_generated_content_are_documented(self):
        text = read("mechanism.md")
        self.assertIn("T1557.002: Adversary-in-the-Middle: ARP Cache Poisoning", text)
        self.assertIn("CAPEC-94: Adversary in the Middle (AiTM)", text)
        self.assertIn("RFC 3550", text)
        self.assertIn("generated", text.lower())
        self.assertIn("videotestsrc", text)


class ModeContract(unittest.TestCase):
    def test_unknown_mode_exits_nonzero_before_scapy_is_needed(self):
        script = os.path.join(LAB, "rtp_mitm.py")
        proc = subprocess.run([sys.executable, script, "not-a-mode"], capture_output=True, text=True, timeout=5)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage: rtp_mitm.py attack|benign", proc.stderr)


class RelayDecision(unittest.TestCase):
    def test_only_poisoned_victim_camera_frames_are_relayed(self):
        self.assertEqual(rtp_mitm.relay_endpoint(CAMERA_IP, VICTIM_IP, CAMERA_MAC, ATTACKER_MAC),
                         (VICTIM_MAC, "camera-to-victim"))
        self.assertEqual(rtp_mitm.relay_endpoint(VICTIM_IP, CAMERA_IP, VICTIM_MAC, ATTACKER_MAC),
                         (CAMERA_MAC, "victim-to-camera"))
        for args in (
            (CAMERA_IP, VICTIM_IP, CAMERA_MAC, CAMERA_MAC),
            (CAMERA_IP, VICTIM_IP, ATTACKER_MAC, ATTACKER_MAC),
            (VICTIM_IP, VICTIM_IP, VICTIM_MAC, ATTACKER_MAC),
        ):
            with self.subTest(args=args):
                self.assertIsNone(rtp_mitm.relay_endpoint(*args))


class RtpPacketHelpers(unittest.TestCase):
    def test_rtp_header_round_trip_preserves_ssrc_sequence_timestamp_and_payload(self):
        payload = b"generated-test-pattern-fragment"
        header = rtp_mitm.build_rtp_header(96, 60000, 0x60000000, 0x1337C0DE, marker=True)
        parsed = rtp_mitm.parse_rtp(header + payload)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["payload_type"], 96)
        self.assertEqual(parsed["seq"], 60000)
        self.assertEqual(parsed["timestamp"], 0x60000000)
        self.assertEqual(parsed["ssrc"], 0x1337C0DE)
        self.assertTrue(parsed["marker"])
        self.assertEqual(parsed["payload"], payload)

    def test_rtp_parser_rejects_non_rtp_or_truncated_input(self):
        self.assertIsNone(rtp_mitm.parse_rtp(b""))
        self.assertIsNone(rtp_mitm.parse_rtp(b"\x00" + b"\x00" * 20))
        self.assertIsNone(rtp_mitm.parse_rtp(b"\x80" + b"\x00" * 5))


class Documentation(unittest.TestCase):
    def test_template_table_mentions_rtp_injection(self):
        with open(os.path.join(ROOT, "skills", "cyberlab", "references", "lab-authoring.md"), encoding="utf-8") as fh:
            text = fh.read()
        row = next((line for line in text.splitlines() if line.startswith("| `rtp-video-injection` |")), "")
        self.assertIn("attack, benign", row)
        self.assertIn("RTP", row)
        self.assertIn("inject", row.lower())


if __name__ == "__main__":
    unittest.main()
