"""Static and unit checks for the Mirai wire-behaviour lab (issue #38).

Run from the repo root: python3 -m unittest discover -s tests
These tests import the generator but never send traffic."""
import importlib.util
import ipaddress
import json
import os
import struct
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB = os.path.join(ROOT, "skills", "cyberlab", "assets", "labs", "mirai-telnet")
sys.path.insert(0, os.path.join(ROOT, "skills", "cyberlab", "scripts"))
import verify


def load_generator():
    spec = importlib.util.spec_from_file_location("mirai_reimpl", os.path.join(LAB, "mirai_reimpl.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class MiraiGenerator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_generator()

    def setUp(self):
        os.environ["SCAN_SUBNET"] = "198.51.100.224/27"
        os.environ["VICTIM_IP"] = "198.51.100.225"
        os.environ["GENERATOR_IP"] = "198.51.100.226"

    def tearDown(self):
        for key in ("SCAN_SUBNET", "VICTIM_IP", "GENERATOR_IP"):
            os.environ.pop(key, None)

    def test_generator_imports_without_telnetlib(self):
        # telnetlib was removed in Python 3.13: the host-side tests must load the generator anyway.
        with mock.patch.dict(sys.modules, {"telnetlib": None}):
            mod = load_generator()
        self.assertTrue(callable(mod.telnet_attempt))
        with open(os.path.join(LAB, "mirai_reimpl.py")) as f:
            top_level = [l for l in f if l.startswith(("import telnetlib", "from telnetlib"))]
        self.assertEqual(top_level, [], "telnetlib must be imported inside telnet_attempt only")

    def test_victim_account_is_in_public_table(self):
        self.assertIn(("admin", "admin"), self.mod.PUBLIC_TABLE)
        self.assertIn(("admin", "password"), self.mod.BRUTE_FORCE_SEQUENCE)
        self.assertEqual(self.mod.BRUTE_FORCE_SEQUENCE[-1], ("admin", "admin"))
        for entry in self.mod.BRUTE_FORCE_SEQUENCE:
            self.assertIn(entry, self.mod.PUBLIC_TABLE)

    def test_scan_targets_are_lab_local_and_keep_the_23_2323_split(self):
        subnet = ipaddress.ip_network("198.51.100.224/27")
        targets = self.mod.scan_targets(subnet, "198.51.100.225")
        self.assertEqual(len(targets), 50)
        victim_probes = [t for t in targets if t[0] == "198.51.100.225"]
        self.assertEqual(len(victim_probes), 26)
        self.assertTrue(any(dst == "198.51.100.227" for dst, _port in targets), "unheld addresses are scanned")
        targets = victim_probes
        self.assertTrue(all(ipaddress.ip_address(dst) in subnet for dst, _port in targets))
        self.assertIn(("198.51.100.225", 23), targets)
        self.assertIn(("198.51.100.225", 2323), targets)
        count2323 = sum(1 for _dst, port in targets if port == 2323)
        self.assertEqual(count2323, 3)
        self.assertAlmostEqual(count2323 / len(targets), 0.1, delta=0.04)

    def test_syn_packet_sequence_number_equals_destination_integer(self):
        dst = "198.51.100.225"
        pkt = self.mod.syn_packet("198.51.100.226", dst, 23, 40000, 38000)
        self.assertEqual(pkt[16:20], ipaddress.ip_address(dst).packed)
        tcp = pkt[20:]
        seq, = struct.unpack("!L", tcp[4:8])
        self.assertEqual(seq, int(ipaddress.ip_address(dst)))
        self.assertEqual(struct.unpack("!H", tcp[:2])[0], 40000)
        self.assertEqual(struct.unpack("!H", tcp[2:4])[0], 23)

    def test_scan_subnet_refuses_non_testnet_ranges(self):
        for bad in ("10.0.0.0/24", "8.8.8.0/24"):
            os.environ["SCAN_SUBNET"] = bad
            with self.subTest(bad=bad), self.assertRaises(SystemExit):
                self.mod.lab_subnet()


class RelationExpectation(unittest.TestCase):
    def test_verify_supports_the_mirai_sequence_relation(self):
        self.assertIn("tcp.seq_raw == ip.dst", verify.RELATIONS)
        good = int(ipaddress.ip_address("198.51.100.225"))
        rows = "\n".join([
            f"0.1|{good}|198.51.100.225|198.51.100.226||aa",
            "0.2|123|198.51.100.227|198.51.100.226||aa",
        ]) + "\n"
        with mock.patch.object(verify, "run", return_value=(0, rows, "")):
            matched, err = verify.matches("x.pcap", "tcp", relation="tcp.seq_raw == ip.dst")
        self.assertIsNone(err)
        self.assertEqual(len(matched), 1)
        self.assertEqual(matched[0][0], 0.1)

    def test_rows_following_keeps_only_later_rows(self):
        rows = [(2.0, 1, set(), "a"), (1.0, 1, set(), "a")]
        earlier = [(1.5, 1, set(), "a")]
        self.assertEqual([row[0] for row in verify.rows_following(rows, earlier)], [2.0])

    def test_expect_json_checks_every_acceptance_claim(self):
        with open(os.path.join(LAB, "expect.json")) as f:
            exp = json.load(f)
        scan = exp["traces"]["scan.pcap"]
        self.assertTrue(any(e.get("relation") == "tcp.seq_raw == ip.dst" for e in scan))
        self.assertTrue(any("tcp.dstport == 23" in e["filter"] for e in scan))
        self.assertTrue(any("tcp.dstport == 2323" in e["filter"] for e in scan))
        self.assertTrue(any(e.get("window") == 1 and "arp.opcode" in e["filter"] for e in scan))
        brute = exp["traces"]["bruteforce.pcap"]
        self.assertTrue(any("Login incorrect" in e["filter"] and e.get("min", 0) >= 2 for e in brute))
        self.assertTrue(any("admin" in e["filter"] for e in brute))
        self.assertTrue(any(e.get("after") == "tcp.payload contains \"Login incorrect\"" and "Welcome to Alpine!" in e["filter"] for e in brute))

    def test_documents_say_reimplementation_not_bot(self):
        for name in ("mission.md", "mechanism.md"):
            with open(os.path.join(LAB, name)) as f:
                text = f.read().lower()
            self.assertIn("reimplementation", text)
            self.assertIn("not", text)
            self.assertIn("bot", text)

    def test_generator_image_is_digest_pinned(self):
        with open(os.path.join(LAB, "docker-compose.yml")) as f:
            compose = f.read()
        self.assertIn("image: python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016", compose)
        self.assertNotIn("image: python:3.12-slim\n", compose)

    def test_method_cites_behavioral_reference_commit_not_tool_version(self):
        with open(os.path.join(LAB, "mission.md")) as f:
            mission = f.read()
        method = next(l for l in mission.splitlines() if l.startswith("- Method:"))
        self.assertIn("4889a6f797237f1d4210839bcefd9f89c57c0770", method)
        self.assertIn("behavioral reference", method)
        self.assertFalse(any(l.startswith("- Tool version:") for l in mission.splitlines()))

    def test_victim_image_is_pinned_and_uses_only_lab_credential(self):
        with open(os.path.join(LAB, "victim-image", "Dockerfile")) as f:
            text = f.read()
        self.assertIn("alpine:3.20@sha256:", text)
        self.assertIn("admin:admin", text)
        self.assertIn("lab-only", text)


if __name__ == "__main__":
    unittest.main()
