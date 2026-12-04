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


@unittest.skipIf(shutil.which("bash") is None, "no bash on PATH")
class CmdNewDoesNotCopyOptIn(unittest.TestCase):
    """'cyberlab new --from <template>' must never opt the new lab in to live-payload mode: the
    template ships LIVE-PAYLOAD.example, and a copied LIVE-PAYLOAD is demoted to .example, so the
    operator re-creates the opt-in only after the safety review (review: new self-opts-in)."""

    def _new(self, bash, from_template):
        parent = tempfile.mkdtemp(prefix="cyberlab-new-")
        self.addCleanup(shutil.rmtree, parent, ignore_errors=True)
        dest = os.path.join(parent, "mylab")
        env = dict(os.environ)
        env.pop("CYBERLAB_TOOLS", None)
        p = subprocess.run([bash, CLI, "new", dest, "--from", from_template],
                           capture_output=True, text=True, env=env)
        return p.returncode, p.stdout + p.stderr, dest

    def test_new_from_msf_live_session_is_not_opted_in(self):
        for bash in BASHES:
            with self.subTest(bash=bash):
                rc, out, dest = self._new(bash, "msf-live-session")
                self.assertEqual(rc, 0, out)
                self.assertTrue(os.path.isfile(os.path.join(dest, "docker-compose.yml")), out)
                self.assertFalse(os.path.isfile(os.path.join(dest, "LIVE-PAYLOAD")),
                                 "a fresh lab must not ship a LIVE-PAYLOAD opt-in")
                self.assertTrue(os.path.isfile(os.path.join(dest, "LIVE-PAYLOAD.example")),
                                "the example opt-in should be copied for the operator to review")

    def test_new_demotes_a_template_live_payload_opt_in(self):
        """Directly exercise the demotion branch: a template that ships a LIVE-PAYLOAD file must
        yield a new lab with LIVE-PAYLOAD.example and no LIVE-PAYLOAD (review: without this the
        demotion code is untested)."""
        labs = os.path.join(TESTS, "..", "skills", "cyberlab", "assets", "labs")
        tpl = tempfile.mkdtemp(prefix="zz-optin-tpl-", dir=labs)
        self.addCleanup(shutil.rmtree, tpl, ignore_errors=True)
        with open(os.path.join(tpl, "docker-compose.yml"), "w") as f:
            f.write("name: cyberlab-optin-tpl\n")
        open(os.path.join(tpl, "LIVE-PAYLOAD"), "w").close()
        for bash in BASHES:
            with self.subTest(bash=bash):
                rc, out, dest = self._new(bash, os.path.basename(tpl))
                self.assertEqual(rc, 0, out)
                self.assertFalse(os.path.isfile(os.path.join(dest, "LIVE-PAYLOAD")),
                                 "the copied opt-in must be demoted")
                self.assertTrue(os.path.isfile(os.path.join(dest, "LIVE-PAYLOAD.example")), out)
                self.assertIn("was NOT copied", out)


if __name__ == "__main__":
    unittest.main()
