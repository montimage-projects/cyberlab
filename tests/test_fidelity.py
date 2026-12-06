"""Fidelity entries of reimplementation labs (issue #78): schema, checks and verify integration.

Run from the repo root: python3 -m unittest discover -s tests
The verify.py integration cases answer tshark at the wrapper (verify.run), so no Docker runs here; one
case builds real pcaps and runs tshark when it is installed (it is in the tools image).
"""
import contextlib
import io
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

TESTS = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(TESTS, "..", "skills", "cyberlab")
SCRIPTS = os.path.join(SKILL, "scripts")
sys.path.insert(0, SCRIPTS)
import verify  # noqa: E402

FT = "a8895ce19251b648d2e215c9b960f34e03f7be2a"
SERVER_GO = "https://github.com/raykaryshyn/FakeTLS/blob/%s/server.go" % FT


def entry(**kw):
    base = {"field": "tls.handshake.random", "filter": "tls.handshake.type == 2", "check": "not_all_zero",
            "source_url": SERVER_GO, "source_lines": "59-60", "claim": "ServerHello random: rand.Read(ab)"}
    base.update(kw)
    return {k: v for k, v in base.items() if v is not None}


def labels(path):
    with open(path) as fh:
        return json.load(fh)


class Schema(unittest.TestCase):
    def test_a_cited_entry_is_accepted(self):
        self.assertEqual(verify.fidelity_problems(entry()), [])

    def test_the_citation_must_be_pinned_to_a_commit(self):
        for url in ("https://github.com/raykaryshyn/FakeTLS/blob/master/server.go",
                    "https://github.com/rapid7/metasploit-framework/blob/4.15.0/lib/msf/core/payload/stager.rb",
                    "server.go", ""):
            with self.subTest(url=url):
                self.assertTrue(verify.fidelity_problems(entry(source_url=url)))
        for url in (SERVER_GO,
                    "https://raw.githubusercontent.com/o/r/%s/src/a.c" % FT,
                    "https://chromium.googlesource.com/chromium/src/+/0123abcd/net/x.cc",
                    "https://example.org/repo/contents/a.py?ref=%s" % FT[:12]):
            with self.subTest(url=url):
                self.assertEqual(verify.fidelity_problems(entry(source_url=url)), [])

    def test_missing_lines_field_or_check_is_refused(self):
        self.assertIn("source_lines", " ".join(verify.fidelity_problems(entry(source_lines=None))))
        self.assertIn("source_lines", " ".join(verify.fidelity_problems(entry(source_lines="around 60"))))
        self.assertIn("no field", verify.fidelity_problems(entry(field=None)))
        self.assertTrue(verify.fidelity_problems(entry(check="looks_random")))
        self.assertTrue(verify.fidelity_problems(entry(check="equals")))          # needs expected
        self.assertTrue(verify.fidelity_problems(entry(colour="red")))            # unknown key
        self.assertTrue(verify.fidelity_problems(entry(slice=[4, 2])))
        self.assertTrue(verify.fidelity_problems(entry(check="matches_regex", expected="(")))
        self.assertEqual(verify.fidelity_problems(entry(field=None, check="present", filter="tls")), [])


class Checks(unittest.TestCase):
    def test_not_all_zero_on_hex_and_escaped_text(self):
        self.assertFalse(verify.fidelity_verdict(entry(), ["00" * 32])[0])
        self.assertFalse(verify.fidelity_verdict(entry(), ["\\x00" * 16])[0])
        self.assertTrue(verify.fidelity_verdict(entry(), ["00" * 31 + "01"])[0])
        self.assertFalse(verify.fidelity_verdict(entry(), [])[0])   # no value is no evidence

    def test_not_constant_across_runs(self):
        e = entry(check="not_constant_across_runs")
        self.assertFalse(verify.fidelity_verdict(e, ["ab" * 32])[0])            # one sample
        self.assertFalse(verify.fidelity_verdict(e, ["ab" * 32, "ab" * 32])[0])
        self.assertTrue(verify.fidelity_verdict(e, ["ab" * 32, "cd" * 32])[0])
        self.assertFalse(verify.fidelity_verdict(e, ["ab" * 32], ["ab" * 32])[0])  # a second run, same value
        self.assertTrue(verify.fidelity_verdict(e, ["ab" * 32], ["cd" * 32])[0])

    def test_equals_length_regex_present_absent(self):
        self.assertTrue(verify.fidelity_verdict(entry(check="equals", expected="0x0301"), ["0x0301"])[0])
        self.assertFalse(verify.fidelity_verdict(entry(check="equals", expected="0x0301"), ["0x0301", "0x0303"])[0])
        self.assertTrue(verify.fidelity_verdict(entry(check="length", expected=32), ["a" * 32])[0])
        self.assertFalse(verify.fidelity_verdict(entry(check="length_min", expected=5), ["/abcd"[:4]])[0])
        self.assertTrue(verify.fidelity_verdict(entry(check="length", expected=2, unit="bytes"), ["abcd"])[0])
        self.assertTrue(verify.fidelity_verdict(entry(check="matches_regex", expected="^www\\."), ["www.uc.com"])[0])
        self.assertTrue(verify.fidelity_verdict(entry(check="present"), [1])[0])
        self.assertFalse(verify.fidelity_verdict(entry(check="absent"), [1])[0])

    def test_value_shaping(self):
        stage = "PAYLOAD_UUID = '00ff'\nSESSION_GUID = '\\x00\\x00'\n".encode().hex()
        e = entry(decode="ascii", extract="SESSION_GUID = '([^']*)'")
        self.assertEqual(verify.shape_values([stage], e), ["\\x00\\x00"])
        self.assertEqual(verify.shape_values(["00:01:02:03"], entry(slice=[1, 3])), ["0102"])
        self.assertEqual(verify.shape_values(["0a0b", "0c0d"], entry(occurrence="first")), ["0a0b"])
        self.assertEqual(verify.shape_values(["aa:bb"], entry()), ["aabb"])


# ------------------------------------------------------------------ verify.py with tshark answered here

def faketls_expect(trace="attack.pcap", reimpl=True, entries=None):
    exp = {"traces": {trace: [{"filter": "tls.handshake.type == 2", "min": 1}]},
           "fidelity": {trace: entries if entries is not None else [
               entry(),
               entry(field="tls.handshake.session_id", source_lines="61-63"),
               entry(field="tls.handshake.extensions_key_share_key_exchange", source_lines="64-66"),
               entry(field="tls.handshake.ciphersuite", check="equals", expected="0x1302", source_lines="64")]}}
    if reimpl:
        exp["reimplementation"] = {"tool": "raykaryshyn/FakeTLS", "source": SERVER_GO, "traces": [trace]}
    return exp


class FakeTshark:
    """Answers verify.run like capinfos, sha256sum and tshark on one FakeTLS trace."""

    def __init__(self, server_fill):
        self.values = {"tls.handshake.random": server_fill, "tls.handshake.session_id": server_fill,
                       "tls.handshake.extensions_key_share_key_exchange": server_fill,
                       "tls.handshake.ciphersuite": "0x1302"}

    def __call__(self, cmd):
        if cmd[0] == "capinfos":
            return 0, "File encapsulation: Ethernet\nNumber of packets: 29\nCapture duration: 1 s\n", ""
        if cmd[0] == "sha256sum":
            return 0, "ab" * 32 + "  x\n", ""
        field = cmd[cmd.index("-e") + 1] if cmd.count("-e") == 1 else None
        if field in self.values:
            return 0, self.values[field] + "\n", ""
        return 0, "0.1|||198.51.100.66||\n", ""   # matches(): one frame


class VerifyIntegration(unittest.TestCase):
    def run_verify(self, exp, server_fill, traces=("attack.pcap",)):
        lab = tempfile.mkdtemp(prefix="cyberlab-fidelity-")
        self.addCleanup(shutil.rmtree, lab, True)
        os.makedirs(os.path.join(lab, "out"))
        for t in traces:
            open(os.path.join(lab, "out", t), "wb").close()
        with open(os.path.join(lab, "expect.json"), "w") as fh:
            json.dump(exp, fh)
        out = io.StringIO()
        with mock.patch.object(verify, "run", FakeTshark(server_fill)), \
             mock.patch.object(sys, "argv", ["verify.py", "--lab", lab]), contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as cm:
                verify.main()
        return cm.exception.code, out.getvalue(), labels(os.path.join(lab, "out", "verify.json"))

    def test_a_v1_style_zero_filled_serverhello_fails(self):
        code, out, report = self.run_verify(faketls_expect(), "00" * 32)
        self.assertEqual(code, 2, out)
        self.assertEqual(out.count("FAIL attack.pcap: fidelity"), 3)
        self.assertIn("server.go lines 59-60", out)
        self.assertTrue(any("fidelity" in c["check"] and not c["ok"] for c in report["attack.pcap"]["checks"]))

    def test_a_v3_style_random_serverhello_passes(self):
        code, out, _ = self.run_verify(faketls_expect(), "f1a6903e27f0c62e790b79bbc1bad7db67807126079abbb49b35894fb46b4565")
        self.assertEqual(code, 0, out)
        self.assertEqual(out.count("PASS attack.pcap: fidelity"), 4)

    def test_a_reimplementation_trace_without_entries_fails(self):
        code, out, _ = self.run_verify(faketls_expect(entries=[]), "11" * 32)
        self.assertEqual(code, 2, out)
        self.assertIn("reimplementation trace has no fidelity entry", out)

    def test_an_uncited_marker_fails_without_running_tshark_on_it(self):
        code, out, _ = self.run_verify(faketls_expect(entries=[entry(source_url=None)]), "11" * 32)
        self.assertEqual(code, 2, out)
        self.assertIn("no source_url", out)

    def test_a_lab_without_fidelity_is_unchanged(self):
        exp = {"traces": {"attack.pcap": [{"filter": "tls", "min": 1}]}}
        code, out, _ = self.run_verify(exp, "00" * 32)
        self.assertEqual(code, 0, out)
        self.assertNotIn("fidelity", out)


# ------------------------------------------------------------------ real tshark, when installed

def serverhello_pcap(path, fill):
    """One Ethernet/IPv4/TCP frame carrying server.go's ServerHello (lines 58-67), random fields = fill()."""
    aa = bytes([0x16, 0x03, 0x03, 0x00, 0x7a, 0x02, 0x00, 0x00, 0x76, 0x03, 0x03])
    ae = bytes([0x13, 0x02, 0x00, 0x00, 0x2e, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x24,
                0x00, 0x1d, 0x00, 0x20])
    tls = aa + fill() + b"\x20" + fill() + ae + fill()
    tcp = struct.pack("!HHIIBBHHH", 443, 40000, 1, 1, 0x50, 0x18, 65535, 0, 0) + tls
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0,
                     bytes([198, 51, 100, 66]), bytes([198, 51, 100, 67])) + tcp
    frame = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00" + ip
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        fh.write(struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame)


@unittest.skipUnless(shutil.which("tshark") and shutil.which("capinfos"), "needs tshark (tools image)")
class RealTshark(unittest.TestCase):
    def test_zero_filled_fails_and_random_passes(self):
        lab = tempfile.mkdtemp(prefix="cyberlab-fidelity-real-")
        self.addCleanup(shutil.rmtree, lab, True)
        os.makedirs(os.path.join(lab, "out"))
        rng = random.Random(78)
        serverhello_pcap(os.path.join(lab, "out", "v1.pcap"), lambda: bytes(32))
        serverhello_pcap(os.path.join(lab, "out", "v3.pcap"), lambda: bytes(rng.randrange(256) for _ in range(32)))
        exp = faketls_expect("v1.pcap")
        exp["traces"]["v3.pcap"] = exp["traces"]["v1.pcap"]
        exp["fidelity"]["v3.pcap"] = exp["fidelity"]["v1.pcap"]
        exp["reimplementation"]["traces"] = ["v1.pcap", "v3.pcap"]
        with open(os.path.join(lab, "expect.json"), "w") as fh:
            json.dump(exp, fh)
        for trace, rc in (("v1.pcap", 2), ("v3.pcap", 0)):
            p = subprocess.run([sys.executable, os.path.join(SCRIPTS, "verify.py"), "--lab", lab, "--trace", trace],
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, rc, p.stdout + p.stderr)


class Templates(unittest.TestCase):
    """AC3: metasploit-stage-4x and msf-live-session carry cited fidelity entries."""

    def load(self, lab):
        with open(os.path.join(SKILL, "assets", "labs", lab, "expect.json")) as fh:
            return json.load(fh)

    def test_templates_carry_valid_cited_entries(self):
        for lab, traces in (("metasploit-stage-4x", ("python-stage.pcap", "windows-stage.pcap")),
                            ("msf-live-session", ("session.pcap",))):
            exp = self.load(lab)
            for trace in traces:
                entries = exp["fidelity"][trace]
                self.assertTrue(entries, (lab, trace))
                for e in entries:
                    with self.subTest(lab=lab, trace=trace, e=e.get("claim")):
                        self.assertEqual(verify.fidelity_problems(e), [])
                        self.assertIn("rapid7/metasploit-framework/blob/", e["source_url"])

    def test_the_emulated_handler_is_declared_a_reimplementation(self):
        exp = self.load("metasploit-stage-4x")
        self.assertEqual(exp["reimplementation"]["traces"], ["python-stage.pcap", "windows-stage.pcap"])
        self.assertNotIn("reimplementation", self.load("msf-live-session"))   # the real msfconsole

    def test_the_handler_randomises_what_the_4_15_loader_randomises(self):
        with open(os.path.join(SKILL, "assets", "labs", "metasploit-stage-4x", "handler-image", "send_stage.rb")) as fh:
            rb = fh.read()
        self.assertIn("PAYLOAD_UUID = ''", rb)
        self.assertIn("SESSION_GUID = ''", rb)
        self.assertIn("SecureRandom.uuid", rb)
        self.assertIn("SecureRandom.hex(16)", rb)
        self.assertNotIn("PAYLOAD_UUID = '0000", rb)

    def test_the_reference_documents_fidelity(self):
        with open(os.path.join(SKILL, "references", "mission.md")) as fh:
            ref = fh.read()
        self.assertIn("**Fidelity (reimplementation labs).**", ref)
        self.assertIn("checked for randomness, never for a value", ref)
        with open(os.path.join(SKILL, "SKILL.md")) as fh:
            self.assertIn("never from the generator's output", fh.read())


if __name__ == "__main__":
    unittest.main()
