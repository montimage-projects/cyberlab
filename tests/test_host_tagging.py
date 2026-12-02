"""Host-tagging template and relational expectation checks (issue #33).

Run from the repo root: python3 -m unittest discover -s tests
The verify.py integration cases fake tshark rows at the wrapper; no Docker or external service runs here.
"""
import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
VERIFY = os.path.join(ROOT, "skills", "cyberlab", "scripts", "verify.py")
LAB = os.path.join(ROOT, "skills", "cyberlab", "assets", "labs", "host-tagging")

spec = importlib.util.spec_from_file_location("cyberlab_verify", VERIFY)
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


def row(t, *sources):
    return (t, 1, set(), sources[0] if sources else "", frozenset(sources))


class RelationHelpers(unittest.TestCase):
    def test_before_after_and_expiry_bounds(self):
        refs = [row(2.0, "aa"), row(4.0, "aa")]
        rows = [row(1.0, "aa"), row(5.0, "aa"), row(8.0, "aa"), row(11.0, "aa")]
        self.assertEqual([1.0], [r[0] for r in verify.rows_before(rows, refs)])
        self.assertEqual([5.0, 8.0, 11.0], [r[0] for r in verify.rows_after(rows, refs)])
        self.assertEqual([5.0, 8.0], [r[0] for r in verify.rows_after(rows, refs, max_delta=6.0)])
        self.assertEqual([11.0], [r[0] for r in verify.rows_after(rows, refs, min_delta=6.0)])
        self.assertEqual([], verify.rows_before(rows, []))
        self.assertEqual([], verify.rows_after(rows, []))

    def test_same_source_matches_any_ip_or_mac_identifier(self):
        refs = [row(1.0, "198.51.100.101", "02:00:00:00:00:65")]
        rows = [
            row(2.0, "198.51.100.101", "02:00:00:00:00:65"),
            row(3.0, "02:00:00:00:00:65"),
            row(4.0, "198.51.100.102", "02:00:00:00:00:66"),
        ]
        self.assertEqual([2.0, 3.0], [r[0] for r in verify.rows_same_source(rows, refs)])


class VerifyRelationsIntegration(unittest.TestCase):
    def run_verify(self, expectations, rows_by_filter):
        with tempfile.TemporaryDirectory(prefix="cyberlab-verify-") as lab:
            os.mkdir(os.path.join(lab, "out"))
            open(os.path.join(lab, "out", "attack.pcap"), "wb").close()
            with open(os.path.join(lab, "expect.json"), "w") as f:
                json.dump({"traces": {"attack.pcap": expectations}}, f)

            def fake_matches(path, flt, field=None, value=None, distinct=None):
                return rows_by_filter.get(flt, []), None

            info = {"frames": 10, "linktype": "ether", "duration": "10", "sha256": "0" * 64}
            argv = ["verify.py", "--lab", lab, "--trace", "attack.pcap"]
            out = io.StringIO()
            with mock.patch.object(verify, "matches", side_effect=fake_matches), \
                 mock.patch.object(verify, "trace_info", return_value=(info, None)), \
                 mock.patch.object(sys, "argv", argv), \
                 contextlib.redirect_stdout(out):
                with self.assertRaises(SystemExit) as cm:
                    verify.main()
            return cm.exception.code, out.getvalue()

    def test_order_same_source_and_expiry_pass(self):
        scan = "scan-filter"
        follow = "follow-filter"
        rows = {
            scan: [row(1.0, "198.51.100.101", "02:00:00:00:00:65"), row(2.0, "198.51.100.101", "02:00:00:00:00:65")],
            follow: [
                row(3.0, "198.51.100.101", "02:00:00:00:00:65"),
                row(7.0, "198.51.100.101", "02:00:00:00:00:65"),
                row(9.0, "198.51.100.101", "02:00:00:00:00:65"),
                row(4.0, "198.51.100.102", "02:00:00:00:00:66"),
            ],
        }
        expectations = [
            {"filter": scan, "min": 2},
            {"filter": follow, "after_filter": scan, "after_max": 6, "same_source_as": scan, "min": 2},
            {"filter": follow, "after_filter": scan, "after_min": 6, "same_source_as": scan, "min": 1},
        ]
        code, out = self.run_verify(expectations, rows)
        self.assertEqual(0, code, out)
        self.assertIn("counted only after the last frame", out)
        self.assertIn("sharing ip.src, ipv6.src or eth.src", out)
        self.assertIn("RESULT PASS", out)

    def test_after_expiry_miss_fails(self):
        scan = "scan-filter"
        follow = "follow-filter"
        rows = {scan: [row(2.0, "a")], follow: [row(5.0, "a")]}
        expectations = [
            {"filter": scan, "min": 1},
            {"filter": follow, "after_filter": scan, "after_min": 6, "min": 1},
        ]
        code, out = self.run_verify(expectations, rows)
        self.assertEqual(2, code, out)
        self.assertIn("FAIL attack.pcap", out)
        self.assertIn("RESULT FAIL", out)

    def test_after_bounds_require_after_filter(self):
        rows = {"follow-filter": [row(1.0, "a")]}
        expectations = [
            {"filter": "follow-filter", "min": 1},
            {"filter": "follow-filter", "after_max": 6, "min": 1},
        ]
        code, out = self.run_verify(expectations, rows)
        self.assertEqual(2, code, out)
        self.assertIn("after_min/after_max need after_filter", out)


class HostTaggingTemplate(unittest.TestCase):
    def test_template_declares_all_acceptance_modes_and_relations(self):
        with open(os.path.join(LAB, "expect.json")) as f:
            exp = json.load(f)
        self.assertEqual({"attack.pcap", "attack-arp.pcap", "attack-expiry.pcap", "benign.pcap"}, set(exp["traces"]))
        attack = exp["traces"]["attack.pcap"]
        self.assertTrue(any("after_filter" in e and "same_source_as" in e for e in attack))
        self.assertTrue(any("before_filter" in e and "198.51.100.102" in e["filter"] for e in attack))
        self.assertTrue(any(e.get("max") == 0 and "198.51.100.102" in e["filter"] for e in attack))
        expiry = exp["traces"]["attack-expiry.pcap"]
        self.assertTrue(any(e.get("after_max") == 6 for e in expiry))
        self.assertTrue(any(e.get("after_min") == 6 for e in expiry))
        arp = exp["traces"]["attack-arp.pcap"]
        self.assertTrue(any(e["filter"].startswith("arp.opcode") and "same_source_as" in e for e in arp))
        benign = exp["traces"]["benign.pcap"]
        self.assertTrue(any(e.get("max") == 0 and "8100" in e["filter"] for e in benign))

    def test_template_has_second_client_and_documents_expiry(self):
        with open(os.path.join(LAB, "docker-compose.yml")) as f:
            compose = f.read()
        with open(os.path.join(LAB, "mechanism.md")) as f:
            mechanism = f.read()
        self.assertIn("client:", compose)
        self.assertIn("198.51.100.102", compose)
        self.assertIn("cap_add: [NET_RAW]", compose)
        self.assertIn("6 seconds", mechanism)
        self.assertIn("ARP only", mechanism)
        self.assertTrue(os.path.isfile(os.path.join(LAB, "mission.md")))


if __name__ == "__main__":
    unittest.main()
