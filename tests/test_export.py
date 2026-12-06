"""cyberlab export (issue #80): verified traces with their own verify.json, provenance and profiles.

Run from the repo root: python3 -m unittest discover -s tests
export.py runs here on temporary labs; no Docker.
"""
import contextlib
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

TESTS = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(TESTS, "..", "skills", "cyberlab", "scripts")
sys.path.insert(0, SCRIPTS)
import export  # noqa: E402


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Lab:
    def __init__(self, root):
        self.dir = os.path.join(root, "lab")
        self.out = os.path.join(self.dir, "out")
        os.makedirs(self.out)
        self.verify, self.traces = {}, {}

    def add(self, name, data=b"pcap-bytes", ok=True, stale=False, prov_sha=None, profile=True):
        stem = name[:-5]
        with open(os.path.join(self.out, name), "wb") as f:
            f.write(data)
        digest = sha(data)
        with open(os.path.join(self.out, stem + ".provenance.json"), "w") as f:
            json.dump({"trace": name, "sha256": prov_sha or digest, "origin": "lab capture"}, f)
        with open(os.path.join(self.out, stem + ".md"), "w") as f:
            f.write("# doc\n")
        self.verify[name] = {"sha256": "0" * 64 if stale else digest,
                             "checks": [{"ok": True, "check": "a"}, {"ok": ok, "check": "b"}]}
        self.traces[name] = [{"filter": "tcp", "min": 1}]
        if profile:
            pdir = os.path.join(self.out, "profiles", "checksum-bad")
            os.makedirs(pdir, exist_ok=True)
            with open(os.path.join(pdir, name), "wb") as f:
                f.write(data + b"-bad")
            with open(os.path.join(pdir, stem + ".profile.json"), "w") as f:
                json.dump({"profile": "checksum-bad", "output": name, "sha256": sha(data + b"-bad"),
                           "source": {"trace": name, "sha256": digest}}, f)
        self.save()

    def save(self):
        with open(os.path.join(self.out, "verify.json"), "w") as f:
            json.dump(self.verify, f)
        with open(os.path.join(self.dir, "expect.json"), "w") as f:
            json.dump({"traces": self.traces}, f)


class Export(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="cyberlab-export-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.lab = Lab(self.root)
        self.dest = os.path.join(self.root, "traces")

    def run_export(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = export.main(["--lab", self.lab.dir, "--dest", self.dest, *args])
        return rc, out.getvalue()

    def test_each_trace_gets_its_own_verify_json_provenance_and_profiles(self):
        self.lab.add("attack.pcap", b"A")
        self.lab.add("benign.pcap", b"B")
        rc, out = self.run_export()
        self.assertEqual(rc, 0, out)
        for stem in ("attack", "benign"):
            for suffix in (".pcap", ".provenance.json", ".md", ".verify.json"):
                self.assertTrue(os.path.isfile(os.path.join(self.dest, stem + suffix)), stem + suffix)
            with open(os.path.join(self.dest, stem + ".verify.json")) as f:
                self.assertEqual(list(json.load(f)), [stem + ".pcap"])
            self.assertTrue(os.path.isfile(os.path.join(self.dest, "profiles", "checksum-bad", stem + ".pcap")))
            self.assertTrue(os.path.isfile(os.path.join(self.dest, "profiles", "checksum-bad", stem + ".profile.json")))
        with open(os.path.join(self.dest, "verify.json")) as f:
            merged = json.load(f)
        self.assertEqual(sorted(merged), ["attack.pcap", "benign.pcap"])
        self.assertEqual(merged["attack.pcap"]["sha256"], sha(b"A"))   # what test_rule.sh compares
        self.assertIn("RESULT PASS export (2 of 2 trace(s))", out)

    def test_unverified_stale_or_changed_traces_are_refused(self):
        self.lab.add("failed.pcap", b"F", ok=False)
        self.lab.add("stale.pcap", b"S", stale=True)
        self.lab.add("changed.pcap", b"C", prov_sha="1" * 64)
        rc, out = self.run_export()
        self.assertEqual(rc, 2, out)
        self.assertIn("FAIL export failed.pcap: it failed 1 of 2 verify check(s)", out)
        self.assertIn("FAIL export stale.pcap: out/verify.json has no current entry", out)
        self.assertIn("FAIL export changed.pcap: its provenance is missing or describes another file", out)
        self.assertFalse(os.path.exists(os.path.join(self.dest, "failed.pcap")))

    def test_a_name_clash_with_another_lab_is_refused(self):
        self.lab.add("attack.pcap", b"A")
        self.assertEqual(self.run_export()[0], 0)
        other = Lab(os.path.join(self.root, "other"))
        other.add("attack.pcap", b"OTHER")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = export.main(["--lab", other.dir, "--dest", self.dest])
        self.assertEqual(rc, 2)
        self.assertIn("already holds another attack.pcap", out.getvalue())
        with open(os.path.join(self.dest, "attack.pcap"), "rb") as f:
            self.assertEqual(f.read(), b"A")

    def test_reexport_of_the_same_trace_is_fine_and_named_traces_only(self):
        self.lab.add("attack.pcap", b"A")
        self.lab.add("benign.pcap", b"B")
        self.assertEqual(self.run_export("--trace", "attack.pcap")[0], 0)
        self.assertFalse(os.path.exists(os.path.join(self.dest, "benign.pcap")))
        self.assertEqual(self.run_export("--trace", "attack.pcap")[0], 0)

    def test_a_profile_of_an_earlier_capture_is_not_copied(self):
        self.lab.add("attack.pcap", b"A")
        rec = os.path.join(self.lab.out, "profiles", "checksum-bad", "attack.profile.json")
        with open(rec) as f:
            d = json.load(f)
        d["source"]["sha256"] = "2" * 64
        with open(rec, "w") as f:
            json.dump(d, f)
        rc, out = self.run_export()
        self.assertEqual(rc, 0, out)
        self.assertFalse(os.path.exists(os.path.join(self.dest, "profiles")))

    def test_bad_names_are_usage_errors(self):
        self.lab.add("attack.pcap", b"A")
        self.assertEqual(self.run_export("--trace", "../x.pcap")[0], 1)
        self.assertEqual(self.run_export("--trace", "attack")[0], 1)

    def test_cli_documents_export(self):
        with open(os.path.join(SCRIPTS, "cyberlab")) as f:
            cli = f.read()
        self.assertIn("export) cmd_export", cli)
        self.assertIn("python3 /cyberlab/export.py --lab /lab --dest /dest", cli)


if __name__ == "__main__":
    unittest.main()
