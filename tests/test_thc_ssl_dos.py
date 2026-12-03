"""Static and unit checks for the THC-SSL-DOS lab (issue #37) and the verify.py `per` key.

Run from the repo root: python3 -m unittest discover -s tests
The verify.py cases fake tshark rows at the wrapper; no Docker or external service runs here.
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

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB = os.path.join(ROOT, "skills", "cyberlab", "assets", "labs", "thc-ssl-dos")
VERIFY = os.path.join(ROOT, "skills", "cyberlab", "scripts", "verify.py")

spec = importlib.util.spec_from_file_location("cyberlab_verify", VERIFY)
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


def read_lab(rel):
    with open(os.path.join(LAB, rel), encoding="utf-8") as f:
        return f.read()


def prow(t, stream, units=1):
    """A verify row whose grouping value is a tcp.stream id."""
    return (t, units, {str(stream)}, "198.51.100.2", frozenset({"198.51.100.2"}))


class VerifyPerGrouping(unittest.TestCase):
    def run_verify(self, expectations, rows_by_filter):
        with tempfile.TemporaryDirectory(prefix="cyberlab-verify-per-") as lab:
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

    def test_per_passes_when_every_group_is_in_range(self):
        rows = {"hs": [prow(1.0, 0, 30), prow(2.0, 1, 40), prow(3.0, 2, 25)]}
        expectations = [{"filter": "hs", "per": "tcp.stream", "min": 20, "max": 50}]
        code, out = self.run_verify(expectations, rows)
        self.assertEqual(0, code, out)
        self.assertIn("25..40 per value", out)
        self.assertIn("RESULT PASS", out)

    def test_per_fails_when_one_group_is_below_min(self):
        rows = {"hs": [prow(1.0, 0, 30), prow(2.0, 1, 3)]}
        expectations = [{"filter": "hs", "per": "tcp.stream", "min": 20}]
        code, out = self.run_verify(expectations, rows)
        self.assertEqual(2, code, out)
        self.assertIn("3..30 per value", out)
        self.assertIn("RESULT FAIL", out)

    def test_per_fails_when_one_group_is_above_max(self):
        rows = {"hs": [prow(1.0, 0, 5), prow(2.0, 1, 60)]}
        expectations = [{"filter": "hs", "per": "tcp.stream", "max": 14}]
        code, out = self.run_verify(expectations, rows)
        self.assertEqual(2, code, out)
        self.assertIn("5..60 per value", out)

    def test_per_units_come_from_counted_occurrences(self):
        rows = {"hs": [prow(1.0, 0, 12), prow(1.5, 0, 12), prow(2.0, 1, 30)]}
        expectations = [{"filter": "hs", "per": "tcp.stream", "min": 20}]
        code, out = self.run_verify(expectations, rows)
        # stream 0 totals 24 (two rows), stream 1 totals 30: both in range
        self.assertEqual(0, code, out)
        self.assertIn("24..30 per value", out)

    def test_per_rejects_window_and_distinct_combinations(self):
        rows = {"hs": [prow(1.0, 0, 30)]}
        for extra in ({"window": 5}, {"distinct": "tcp.stream"}):
            expectations = [{"filter": "hs", "per": "tcp.stream", "min": 1, **extra}]
            code, out = self.run_verify(expectations, rows)
            self.assertEqual(2, code, out)
            self.assertIn("cannot combine with window or distinct", out)

    def test_per_is_a_documented_key(self):
        self.assertIn("per", verify.KEYS)
        doc = verify.__doc__
        self.assertIn('"per": F', doc)
        self.assertIn("per-connection", doc)


class ThcSslDosLabStatics(unittest.TestCase):
    def test_compose_follows_the_lab_contract(self):
        compose = read_lab("docker-compose.yml")
        self.assertIn("name: cyberlab-", compose)
        self.assertIn("internal: true", compose)
        self.assertIn("com.docker.network.bridge.inhibit_ipv4", compose)
        self.assertNotIn("ports:", compose)
        self.assertIn('network_mode: "service:victim"', compose)
        self.assertIn("${CYBERLAB_TOOLS:-cyberlab/tools:local}", compose)
        self.assertIn("-w /cap/${PCAP", compose)
        self.assertIn("service_healthy", compose)
        self.assertIn("MODE", compose)
        self.assertIn("CYBERLAB_PROJECT_SUFFIX", compose)

    def test_generator_dockerfile_pins_the_source_archive_and_licence(self):
        dockerfile = read_lab(os.path.join("generator-image", "Dockerfile"))
        self.assertIn("ADD --checksum=sha256:", dockerfile)
        self.assertIn("9d00c3d459b5fc88b9851d14a751fe7d54e430e6ba6ec9b0eaa621fa8734f700", dockerfile)
        self.assertIn("d08518f2cc24eee9b238e508ee4ffcb5203c6abf", dockerfile)
        self.assertIn("org.opencontainers.image.revision", dockerfile)
        self.assertIn("org.opencontainers.image.source", dockerfile)
        self.assertIn("org.opencontainers.image.licenses", dockerfile)
        self.assertIn("GPL-3.0", dockerfile)
        self.assertIn("libssl-dev=3.0.22-1~deb12u2", dockerfile)
        self.assertIn("openssl=3.0.22-1~deb12u2", dockerfile)
        self.assertIn("debian:12-slim@sha256:", dockerfile)

    def test_victim_accepts_client_renegotiation_on_pinned_tls12(self):
        dockerfile = read_lab(os.path.join("victim-image", "Dockerfile"))
        self.assertIn("openssl=3.0.22-1~deb12u2", dockerfile)
        self.assertIn("openssl req -x509", dockerfile)
        self.assertIn("victim.invalid", dockerfile)
        start = read_lab(os.path.join("victim-image", "start.sh"))
        self.assertIn("s_server", start)
        self.assertIn("-client_renegotiation", start)
        self.assertIn("-tls1_2", start)
        self.assertIn("/etc/lab-tls/server.crt", start)

    def test_no_key_or_certificate_material_in_the_lab_directory(self):
        offenders = []
        for dirpath, _dirs, files in os.walk(LAB):
            for name in files:
                if os.path.splitext(name)[1].lower() in (".pem", ".key", ".crt", ".cer", ".der", ".p12", ".pfx"):
                    offenders.append(os.path.join(dirpath, name))
        self.assertEqual([], offenders)

    def test_expectations_use_record_layer_fields_only(self):
        exp = json.loads(read_lab("expect.json"))
        self.assertEqual({"attack.pcap", "benign.pcap"}, set(exp["traces"]))
        allowed_keys = {"filter", "min", "max", "endpoints", "count_field", "count_value", "distinct", "per", "claim"}
        for trace, exps in exp["traces"].items():
            for e in exps:
                self.assertLessEqual(set(e), allowed_keys, f"{trace}: {e}")
                flt = e["filter"]
                for forbidden in ("tls.handshake", "http", "tls.app_data", "x509"):
                    self.assertNotIn(forbidden, flt, f"{trace}: {e}")
        attack = exp["traces"]["attack.pcap"]
        reneg = [e for e in attack if e.get("per") == "tcp.stream" and e.get("min", 0) > 14]
        self.assertEqual(1, len(reneg), attack)
        self.assertEqual("22", str(reneg[0]["count_value"]))
        parallel = [e for e in attack if e.get("distinct") == "tcp.stream" and e.get("min", 0) >= 8]
        self.assertTrue(parallel, attack)
        benign = exp["traces"]["benign.pcap"]
        single = [e for e in benign if e.get("per") == "tcp.stream" and e.get("max") is not None]
        self.assertEqual(1, len(single), benign)
        self.assertLessEqual(single[0]["max"], 14)

    def test_mission_documents_tls_version_and_tool_modes(self):
        mission = read_lab("mission.md")
        method = next(line for line in mission.splitlines() if line.startswith("- Method:"))
        self.assertIn("TLS 1.2", method)
        modes = next(line for line in mission.splitlines() if line.startswith("- Tool modes:"))
        for needle in ("thc-ssl-dos", "-l", "--accept", "--skip-delay", "not traced"):
            self.assertIn(needle, modes)
        traces = [line for line in mission.splitlines() if line.startswith("- Traces:")]
        self.assertEqual(2, len(traces))
        self.assertTrue(any("attack.pcap" in line and "tls.record.content_type" in line for line in traces))
        self.assertTrue(any("benign.pcap" in line for line in traces))

    def test_mechanism_compares_with_lab_261(self):
        mechanism = read_lab("mechanism.md")
        self.assertIn("lab 261", mechanism.lower())
        self.assertIn("s_client", mechanism)
        self.assertIn("parallel", mechanism.lower())
        self.assertIn("```mermaid", mechanism)


if __name__ == "__main__":
    unittest.main()
