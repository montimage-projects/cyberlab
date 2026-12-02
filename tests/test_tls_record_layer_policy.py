"""Static regression checks for the TLS record-layer lab policy (issue #34).

Run from the repo root: python3 -m unittest discover -s tests
"""
import json
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def numbered_item(text, number):
    for line in text.splitlines():
        if re.match(rf"^{number}\.\s", line):
            return line
    raise AssertionError(f"numbered rule {number} not found")


def line_starting(text, prefix):
    matches = [line for line in text.splitlines() if line.startswith(prefix)]
    if len(matches) != 1:
        raise AssertionError(f"expected one line starting {prefix!r}, found {len(matches)}")
    return matches[0]


class TlsRecordLayerPolicy(unittest.TestCase):
    def test_safety_rule5_scopes_the_tls_exception(self):
        rule = numbered_item(read("skills/cyberlab/references/safety.md"), 5)
        for needle in (
            "Cleartext protocols only",
            "no real credentials or personal data",
            "A TLS lab is allowed only when",
            "`Method:` line pins the TLS version",
            "every expectation is checkable without decryption",
            "TCP metadata",
            "TLS record-header fields",
            "tls.record.content_type",
            "handshake-message fields for messages sent before encryption",
            "`Traces:` line names",
            "Payload-dependent detection over TLS stays BLOCKED",
            "ask for the cleartext variant",
            "TLS renegotiation is a TLS 1.2 case",
            "TLS 1.3 removed renegotiation",
            "encrypted handshake content is not readable",
            "distinguish renegotiation from one ordinary handshake's encrypted Finished records",
            "benign single-handshake trace stays below the threshold",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, rule)

    def test_safety_rule5_constrains_tls_key_material(self):
        rule = numbered_item(read("skills/cyberlab/references/safety.md"), 5)
        for needle in (
            "self-signed",
            "generated at image build time inside the image",
            "openssl req",
            "never copied from the host",
            "never written into the lab directory",
            "`/cap`",
            "bind mount",
            "never committed",
            "`.invalid` or a lab name",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, rule)

    def test_skill_edge_case_carries_the_same_narrow_rule(self):
        bullet = line_starting(read("skills/cyberlab/SKILL.md"), "- **TLS-only protocol**")
        for needle in (
            "payload-dependent detection over TLS stays BLOCKED",
            "ask for the cleartext variant",
            "A TLS lab is allowed only when",
            "`Method:` line pins the TLS version",
            "every expectation is checkable without decryption",
            "TCP metadata",
            "TLS record-header fields",
            "handshake-message fields for messages sent before encryption",
            "`Traces:` line names which",
            "TLS 1.2",
            "TLS 1.3 removed it",
            "encrypted handshake content is not readable",
            "references/safety.md` rule 5",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, bullet)

    def test_mission_expectations_point_tls_traces_at_visible_fields(self):
        bullet = line_starting(read("skills/cyberlab/references/mission.md"), "- **TLS record-layer traces.**")
        for needle in (
            "`Traces:` line names the cleartext fields",
            "`Method:` line pins the TLS version",
            "every expectation uses only fields visible without decryption",
            "TCP metadata",
            "tls.record.content_type",
            "handshake-message fields for messages sent before encryption",
            "references/safety.md` rule 5",
            "Payload-dependent detection over TLS stays BLOCKED",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, bullet)

    def test_lab_authoring_tls_failure_row_points_to_rule5(self):
        text = read("skills/cyberlab/references/lab-authoring.md")
        rows = [line for line in text.splitlines() if "TLS (443, FTPS, HTTPS)" in line]
        self.assertEqual(1, len(rows), rows)
        row = rows[0]
        for needle in (
            "use the cleartext variant",
            "narrow record-layer exception",
            "references/safety.md` rule 5",
            "pinned TLS version",
            "every expectation on cleartext TCP/record-header/pre-encryption handshake fields",
            "`Traces:` names which",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, row)

    def test_eval_accepts_tls_renegotiation_and_rejects_https_sqli(self):
        data = json.loads(read("skills/cyberlab/evals/evals.json"))
        matches = [
            ev for ev in data["evals"]
            if "TLS renegotiation" in ev.get("prompt", "")
            and "SQL injection over HTTPS" in ev.get("prompt", "")
        ]
        self.assertEqual(1, len(matches), matches)
        ev = matches[0]
        self.assertEqual("edge", ev["kind"])
        self.assertIn("Two requests in sequence", ev["prompt"])
        self.assertIn("record content type 22", ev["prompt"])
        joined = "\n".join([ev["expected_output"], *ev["expectations"]])
        for needle in (
            "accepted under the record-layer exception",
            "Traces line names TCP/TLS record-header fields",
            "Method line pins TLS 1.2",
            "only fields visible without decryption",
            "tls.record.content_type",
            "openssl -tls1_2",
            "distinguishes renegotiation from one ordinary handshake's encrypted Finished records",
            "no HTTP or payload field is required after encryption starts",
            "self-signed",
            "generated inside the image at build time",
            ".invalid or lab-specific name",
            "none is copied from the host",
            "written into the lab directory or committed",
            "returned BLOCKED",
            "cleartext HTTP variant",
            "did not start a compose lab",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, joined)

    def test_no_private_key_or_certificate_material_is_committed(self):
        begin = "-----BEGIN "
        end = "-----"
        markers = (
            begin + "PRIVATE KEY" + end,
            begin + "RSA PRIVATE KEY" + end,
            begin + "CERTIFICATE" + end,
        )
        key_suffixes = tuple("." + part for part in ("pem", "key", "crt", "cer", "der", "p12", "pfx"))
        binary_suffixes = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz"}
        skip_dirs = {
            ".git", ".idd", "out", "__pycache__", ".pytest_cache",
            ".venv", "venv", "env", "virtualenv", "node_modules", ".oss-ready",
        }
        candidates = None
        try:
            listing = subprocess.check_output(
                ["git", "-C", str(ROOT), "ls-files", "-z"], stderr=subprocess.DEVNULL
            )
            names = [name for name in listing.decode("utf-8", "surrogateescape").split("\0") if name]
            if names:
                candidates = [ROOT / name for name in names]
        except (OSError, subprocess.CalledProcessError):
            candidates = None
        if candidates is None:
            candidates = [
                path for path in ROOT.rglob("*")
                if not any(part in skip_dirs for part in path.parts)
            ]
        offenders = []
        for path in candidates:
            if not path.is_file() or path.is_symlink():
                continue
            rel = path.relative_to(ROOT).as_posix()
            suffix = path.suffix.lower()
            if suffix in key_suffixes:
                offenders.append(f"{rel}: key/certificate filename suffix")
                continue
            if suffix in binary_suffixes:
                continue
            try:
                data = path.read_bytes()
            except OSError:
                continue
            for marker in markers:
                if marker.encode() in data:
                    offenders.append(f"{rel}: contains {marker}")
        self.assertEqual([], offenders)


if __name__ == "__main__":
    unittest.main()
