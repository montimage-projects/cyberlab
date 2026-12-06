"""Private-to-outside addressing (issue #80): private-alias.sh, the batch-2 forced-auth wan-* technique.

Run from the repo root: python3 -m unittest discover -s tests
The script runs with --dry-run (it prints the ip commands); no network is changed.
"""
import os
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILL = os.path.join(ROOT, "skills", "cyberlab")
SCRIPT = os.path.join(SKILL, "assets", "addressing", "private-alias.sh")


def run(*args, dev=None):
    env = dict(os.environ)
    if dev:
        env["DEV"] = dev
    return subprocess.run(["sh", SCRIPT, "--dry-run", *args], capture_output=True, text=True, env=env)


class PrivateAlias(unittest.TestCase):
    def test_client_alias_and_routes_to_the_outside_server(self):
        p = run("alias", "10.20.0.32", "192.0.2.10")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.splitlines(), ["ip addr add 10.20.0.32/32 dev eth0",
                                                 "ip route add 192.0.2.10/32 dev eth0 src 10.20.0.32"])

    def test_server_routes_back_and_runs_its_command(self):
        p = run("route", "10.20.0.32", "--", "echo", "server-up", dev="eth1")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.splitlines(), ["ip route add 10.20.0.32/32 dev eth1", "server-up"])

    def test_bad_addresses_fail_closed_before_any_change(self):
        for args in (("alias", "192.0.2.32", "192.0.2.10"),       # alias not RFC 1918
                     ("alias", "10.20.0.32", "8.8.8.8"),          # a real outside host
                     ("alias", "10.20.0.32"),                     # no peer
                     ("alias", "10.20.0.300", "192.0.2.10"),
                     ("route", "192.0.2.10"),
                     ("bogus",)):
            with self.subTest(args=args):
                p = run(*args)
                self.assertEqual(p.returncode, 2)
                self.assertEqual(p.stdout, "")

    def test_rfc1918_ranges(self):
        for ip in ("10.0.0.1", "172.16.0.1", "172.31.255.1", "192.168.1.1"):
            self.assertEqual(run("alias", ip, "203.0.113.5").returncode, 0, ip)
        for ip in ("172.15.0.1", "172.32.0.1", "192.169.0.1", "11.0.0.1"):
            self.assertEqual(run("alias", ip, "203.0.113.5").returncode, 2, ip)

    def test_new_wires_the_option_and_the_guide_documents_it(self):
        with open(os.path.join(SKILL, "scripts", "cyberlab")) as f:
            cli = f.read()
        self.assertIn("--addressing private-to-outside", cli)
        self.assertIn('assets/addressing/private-alias.sh', cli)
        with open(os.path.join(SKILL, "references", "lab-authoring.md")) as f:
            guide = f.read()
        self.assertIn("## Private-to-outside addressing", guide)
        self.assertIn("addressing: private-to-outside", guide)


if __name__ == "__main__":
    unittest.main()
