"""Live-payload opt-in gating in the cyberlab CLI (skills/cyberlab/scripts/cyberlab, issue #58).

Run from the repo root: python3 -m unittest discover -s tests
These cases exercise only the opt-in refusals, which the CLI decides before it touches Docker:
a per-mission LIVE-PAYLOAD sentinel file AND the per-run --live-payload flag are both required, so
the default never runs a working payload and a live-payload lab never runs in the default mode."""
import os
import shutil
import subprocess
import tempfile
import unittest

TESTS = os.path.dirname(os.path.abspath(__file__))
CLI = os.path.join(TESTS, "..", "skills", "cyberlab", "scripts", "cyberlab")


def _bashes():
    seen, found = set(), []
    for path in ("/bin/bash", shutil.which("bash")):
        if path and os.path.exists(path):
            real = os.path.realpath(path)
            if real not in seen:
                seen.add(real)
                found.append(path)
    return found


BASHES = _bashes()


@unittest.skipIf(shutil.which("bash") is None, "no bash on PATH")
class LivePayloadOptIn(unittest.TestCase):
    def _lab(self, sentinel):
        d = tempfile.mkdtemp(prefix="cyberlab-lp-")
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        with open(os.path.join(d, "docker-compose.yml"), "w") as f:
            f.write("name: cyberlab-lp\n")
        with open(os.path.join(d, "expect.json"), "w") as f:
            f.write('{"traces": {"attack.pcap": []}}\n')
        if sentinel:
            open(os.path.join(d, "LIVE-PAYLOAD"), "w").close()
        return d

    def _run(self, bash, lab, *args):
        env = dict(os.environ)
        env.pop("CYBERLAB_TOOLS", None)
        p = subprocess.run([bash, CLI, "run", lab, "attack", *args],
                           capture_output=True, text=True, env=env)
        return p.returncode, p.stdout + p.stderr

    def test_flag_without_sentinel_is_refused(self):
        lab = self._lab(sentinel=False)
        for bash in BASHES:
            with self.subTest(bash=bash):
                rc, out = self._run(bash, lab, "--live-payload")
                self.assertEqual(rc, 2, out)
                self.assertIn("has not opted in", out)

    def test_sentinel_without_flag_is_refused(self):
        lab = self._lab(sentinel=True)
        for bash in BASHES:
            with self.subTest(bash=bash):
                rc, out = self._run(bash, lab)
                self.assertEqual(rc, 2, out)
                self.assertIn("is a live-payload lab", out)

    def test_default_lab_never_mentions_live_payload(self):
        """A plain lab (no sentinel, no flag) is not treated as live-payload: no refusal fires here
        (it proceeds to the Docker checks, which are not exercised in this test)."""
        lab = self._lab(sentinel=False)
        for bash in BASHES:
            with self.subTest(bash=bash):
                _rc, out = self._run(bash, lab)
                self.assertNotIn("has not opted in", out)
                self.assertNotIn("is a live-payload lab", out)


if __name__ == "__main__":
    unittest.main()
