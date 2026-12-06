"""cyberlab new picks a free TEST-NET subnet (issue #80): subnet.py on temporary labs, no Docker.

Run from the repo root: python3 -m unittest discover -s tests
"""
import contextlib
import io
import ipaddress
import json
import os
import shutil
import sys
import tempfile
import unittest

TESTS = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(TESTS, "..", "skills", "cyberlab")
sys.path.insert(0, os.path.join(SKILL, "scripts"))
import subnet  # noqa: E402

N = ipaddress.ip_network


class Choose(unittest.TestCase):
    def test_keeps_a_free_subnet_and_moves_a_used_one(self):
        cur = N("198.51.100.128/27")
        self.assertEqual(subnet.choose(cur, []), cur)
        self.assertEqual(subnet.choose(cur, [N("198.51.100.128/27")]), N("192.0.2.0/27"))
        self.assertEqual(subnet.choose(cur, [N("192.0.2.0/24"), N("198.51.100.0/25"), N("198.51.100.128/26")]),
                         N("198.51.100.192/27"))

    def test_overlap_counts_not_only_equality(self):
        cur = N("198.51.100.160/27")
        self.assertNotEqual(subnet.choose(cur, [N("198.51.100.0/24")]), cur)

    def test_explicit_subnet_must_be_test_net_and_same_size(self):
        cur = N("198.51.100.128/27")
        self.assertEqual(subnet.choose(cur, [], "203.0.113.64/27"), N("203.0.113.64/27"))
        for bad in ("10.0.0.0/27", "203.0.113.0/26", "203.0.113.65/27"):
            with self.assertRaises(ValueError):
                subnet.choose(cur, [], bad)

    def test_none_when_every_block_is_used(self):
        self.assertIsNone(subnet.choose(N("198.51.100.0/24"), [N("192.0.2.0/24"), N("198.51.100.0/24"), N("203.0.113.0/24")]))


class Rewrite(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="cyberlab-subnet-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.lab = os.path.join(self.root, "mylab")
        os.makedirs(os.path.join(self.lab, "server-image", "zones"))
        os.makedirs(os.path.join(self.lab, "out"))
        self.files = {
            "docker-compose.yml": "ipam: { config: [ { subnet: 198.51.100.128/27 } ] }\n"
                                  "networks: { lab: { ipv4_address: 198.51.100.130 } }\ncommand: [\"198.51.100.130\"]\n",
            "expect.json": json.dumps({"traces": {"a.pcap": [{"filter": "ip.src && !(ip.src == 198.51.100.128/27)",
                                                             "max": 0}, {"filter": "dns.a == 203.0.113.15", "min": 1}]}}),
            "server-image/zones/corp.invalid.db": "ns1 IN A 198.51.100.130\nwww IN A 198.51.100.131\n",
            "mission.md": "victim 198.51.100.130, flux answers 203.0.113.11, version 9.18.49.1\n",
            "out/verify.json": "198.51.100.130",
        }
        for rel, text in self.files.items():
            with open(os.path.join(self.lab, rel), "w") as f:
                f.write(text)
        with open(os.path.join(self.lab, "blob.bin"), "wb") as f:
            f.write(b"\xff\xfe198.51.100.130")

    def read(self, rel):
        with open(os.path.join(self.lab, rel)) as f:
            return f.read()

    def run_main(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = subnet.main(["--lab", self.lab, "--labs-root", self.root, "--self-name", "mylab", *args])
        return rc, out.getvalue()

    def test_a_used_subnet_is_moved_everywhere_but_out_and_binaries(self):
        rc, out = self.run_main("--used", "198.51.100.128/27")
        self.assertEqual(rc, 0)
        self.assertIn("PASS new subnet 198.51.100.128/27 -> 192.0.2.0/27", out)
        compose = self.read("docker-compose.yml")
        self.assertIn("subnet: 192.0.2.0/27", compose)
        self.assertIn("ipv4_address: 192.0.2.2", compose)
        self.assertIn('"192.0.2.2"', compose)
        self.assertIn("!(ip.src == 192.0.2.0/27)", self.read("expect.json"))
        self.assertIn("dns.a == 203.0.113.15", self.read("expect.json"))          # outside the subnet: untouched
        self.assertIn("www IN A 192.0.2.3", self.read("server-image/zones/corp.invalid.db"))
        self.assertIn("version 9.18.49.1", self.read("mission.md"))                 # not an address of the subnet
        self.assertIn("flux answers 203.0.113.11", self.read("mission.md"))
        self.assertEqual(self.read("out/verify.json"), "198.51.100.130")
        with open(os.path.join(self.lab, "blob.bin"), "rb") as f:
            self.assertIn(b"198.51.100.130", f.read())

    def test_a_sibling_lab_counts_as_used_and_the_lab_itself_does_not(self):
        rc, out = self.run_main()
        self.assertIn("kept", out)
        os.makedirs(os.path.join(self.root, "other"))
        with open(os.path.join(self.root, "other", "docker-compose.yml"), "w") as f:
            f.write("ipam: { config: [ { subnet: 198.51.100.128/27 } ] }\n")
        rc, out = self.run_main()
        self.assertIn("-> 192.0.2.0/27", out)

    def test_a_multi_subnet_lab_is_kept(self):
        with open(os.path.join(self.lab, "docker-compose.yml"), "a") as f:
            f.write("ipam: { config: [ { subnet: 198.51.100.224/28 } ] }\n")
        rc, out = self.run_main("--used", "198.51.100.128/27")
        self.assertIn("pins 2 subnets", out)
        self.assertIn("198.51.100.130", self.read("docker-compose.yml"))

    def test_cli_wires_the_subnet_option(self):
        with open(os.path.join(SKILL, "scripts", "cyberlab")) as f:
            cli = f.read()
        self.assertIn("--subnet auto|keep|<cidr>", cli)
        self.assertIn("python3 /cyberlab/subnet.py --lab /lab --labs-root /labs", cli)


if __name__ == "__main__":
    unittest.main()
