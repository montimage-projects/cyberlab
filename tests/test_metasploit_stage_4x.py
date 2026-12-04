"""Static and unit checks for the Metasploit 4.15.0 staging lab (issue #59).

Run from the repo root: python3 -m unittest discover -s tests
These tests never build the image, run Metasploit, or send traffic."""
import ast
import io
import json
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB = os.path.join(ROOT, "skills", "cyberlab", "assets", "labs", "metasploit-stage-4x")
SCRIPTS = os.path.join(ROOT, "skills", "cyberlab", "scripts")
sys.path.insert(0, SCRIPTS)
import dockerfile_sources
import trace_doc

COMMIT = "6793dd27ab3e6c6babb7d19bf1a467ba4a501cb4"
ARCHIVE_SHA = "75078fe77bc50fa0d5866fce40b8ffc00f5ff175afec9822ad2b35e7dcd59073"
BASE_DIGEST = "sha256:61f83980ba8b01c7c46906d9b1092433a11ce2e2910dfc7fee5ae01ca5fdf217"


def read(*parts):
    with open(os.path.join(LAB, *parts)) as f:
        return f.read()


class PinnedImage(unittest.TestCase):
    def test_dockerfile_pins_base_digest_checksummed_source_and_version_labels(self):
        text = read("handler-image", "Dockerfile")
        self.assertIn("FROM ruby:2.4.1-slim@" + BASE_DIGEST, text)
        self.assertIn("ADD --checksum=sha256:${MSF_SHA256}", text)
        self.assertIn(COMMIT, text)
        self.assertIn(ARCHIVE_SHA, text)
        self.assertIn('ARG MSF_VERSION=4.15.0', text)
        self.assertIn("org.opencontainers.image.revision", text)
        self.assertIn("org.opencontainers.image.source", text)
        self.assertIn('org.opencontainers.image.version="${MSF_VERSION}"', text)
        self.assertIn("BSD-3-Clause", text)
        self.assertIn('org.cyberlab.era="2017-07"', text)

    def test_dockerfile_source_facts_record_pinned_archive_and_version(self):
        p = dockerfile_sources.parse_dockerfile(
            os.path.join(LAB, "handler-image", "Dockerfile"),
            {"MSF_COMMIT": COMMIT, "MSF_VERSION": "4.15.0", "MSF_SHA256": ARCHIVE_SHA})
        self.assertTrue(p["has_checksum"])
        self.assertEqual(p["adds"][0]["checksum"], "sha256:" + ARCHIVE_SHA)
        self.assertIn(COMMIT, p["adds"][0]["url"])
        self.assertEqual(p["labels"]["org.opencontainers.image.revision"], COMMIT)
        self.assertEqual(p["labels"]["org.opencontainers.image.version"], "4.15.0")
        self.assertEqual(p["run_fetches"], [])


class SafetyInertStage(unittest.TestCase):
    def test_target_stub_never_executes_the_received_stage(self):
        src = read("stub_target.py")
        tree = ast.parse(src)
        bad = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("exec", "eval", "compile"):
                bad.append(node.func.id)
        self.assertEqual(bad, [], "the target must not exec/eval the received stage (safety.md rule 2)")
        self.assertIn("NOT executed", src)

    def test_handler_stage_body_is_an_inert_marker_not_a_weapon(self):
        rb = read("handler-image", "send_stage.rb")
        self.assertIn("metasploit-4.15.0-python-meterpreter-stage", rb)
        self.assertIn("MSF-4.15.0-WINDOWS-X86-METERPRETER-STAGE", rb)
        self.assertIn("INERT", rb)
        for weapon in ("/bin/sh", "/bin/bash", "system(", "IO.popen", "Kernel.exec", "spawn(", "`"):
            self.assertNotIn(weapon, rb, f"handler must carry no runnable payload ({weapon})")


class LengthPrefixByteOrder(unittest.TestCase):
    """The prefix byte order follows the pinned 4.15.0 source: python/reverse_tcp.rb packs "N"
    (big-endian), lib/msf/core/payload/windows.rb packs 'V' (little-endian DWORD)."""

    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location("msf4x_stub_target", os.path.join(LAB, "stub_target.py"))
        cls.stub = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.stub)

    def test_target_reads_python_big_endian_and_windows_little_endian(self):
        self.assertEqual(self.stub.LENGTH_FORMAT, {"python-stage": ">I", "windows-stage": "<I"})
        self.assertEqual(self.stub.stage_length("python-stage", b"\x00\x00\x01\x00"), 256)
        self.assertEqual(self.stub.stage_length("windows-stage", b"\x00\x01\x00\x00"), 256)

    def test_handler_packs_python_N_and_windows_V(self):
        rb = read("handler-image", "send_stage.rb")
        self.assertIn("LENGTH_PACK = { 'python-stage' => 'N', 'windows-stage' => 'V' }", rb)
        self.assertIn("pack(LENGTH_PACK.fetch(MODE))", rb)
        self.assertNotIn("pack('N'))", rb, "the prefix byte order must come from LENGTH_PACK, per mode")

    def test_python_stage_carries_the_patched_config_constants_as_plain_source(self):
        rb = read("handler-image", "send_stage.rb")
        for line in ("TRY_TO_FORK = True", "SESSION_EXPIRATION_TIMEOUT = 604800",
                     "SESSION_COMMUNICATION_TIMEOUT = 300", "SESSION_RETRY_TOTAL = 3600",
                     "SESSION_RETRY_WAIT = 10", "PAYLOAD_UUID = '"):
            self.assertIn(line, rb)


class MissionBrief(unittest.TestCase):
    def test_brief_carries_tool_version_and_era(self):
        m = trace_doc.read_mission(LAB)
        self.assertIn("4.15.0", m["fields"].get("Tool version", ""))
        self.assertEqual(m["fields"].get("Era"), "2017-07")

    def test_brief_names_the_attack_technique_and_no_cve(self):
        text = read("mission.md")
        self.assertIn("T1105", text)
        self.assertIn("no CVE", text)
        self.assertIn("references/safety.md", text)


class Expectations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(LAB, "expect.json")) as f:
            cls.expect = json.load(f)

    def test_python_stage_checks_the_plain_source_version_marker(self):
        exps = self.expect["traces"]["python-stage.pcap"]
        self.assertTrue(any('contains "TRY_TO_FORK = True"' in e["filter"] and e.get("min", 0) >= 1 for e in exps))
        self.assertFalse(any('contains "import"' in e["filter"] and e.get("min", 0) >= 1 for e in exps),
                         '"import" also matches the modern base64+zlib wrapper; it is no era marker')
        self.assertTrue(any("metasploit-4.15.0-python-meterpreter-stage" in e["filter"] for e in exps))
        self.assertTrue(any("version marker" in e.get("claim", "") for e in exps))

    def test_python_stage_rejects_the_modern_base64_zlib_wrapper(self):
        exps = self.expect["traces"]["python-stage.pcap"]
        for word in ("zlib", "b64decode"):
            self.assertTrue(any(f'contains "{word}"' in e["filter"] and e.get("max") == 0 for e in exps), word)

    def test_inert_python_stage_has_no_wrapper_words_on_the_wire(self):
        rb = read("handler-image", "send_stage.rb")
        stage = rb.split("PYTHON_STAGE = <<~'PY'", 1)[1].split("\nPY\n", 1)[0]
        self.assertIn("TRY_TO_FORK = True", stage)
        for word in ("zlib", "b64decode"):
            self.assertNotIn(word, stage, f"the stage body is on the wire; {word!r} would trip its max:0 check")

    def test_windows_stage_checks_the_length_prefixed_marker(self):
        exps = self.expect["traces"]["windows-stage.pcap"]
        self.assertTrue(any("WINDOWS-X86-METERPRETER-STAGE" in e["filter"] and e.get("min", 0) >= 1 for e in exps))

    def test_benign_asserts_no_stage_marker(self):
        exps = self.expect["traces"]["benign.pcap"]
        self.assertTrue(any('contains "import"' in e["filter"] and e.get("max") == 0 for e in exps))
        self.assertTrue(any("METERPRETER-STAGE" in e["filter"] and e.get("max") == 0 for e in exps))
        self.assertTrue(any(e.get("min", 0) >= 1 for e in exps), "benign must carry a positive expectation too")


class MechanismAndCompose(unittest.TestCase):
    def test_roles_name_target_and_handler_for_every_trace(self):
        mech = trace_doc.read_mechanism(LAB)
        for t in ("python-stage.pcap", "windows-stage.pcap", "benign.pcap"):
            self.assertEqual(dict(mech["roles"].get(t, [])), {"Target": "generator", "Handler": "victim"})

    def test_mermaid_blocks_pass_the_repo_lint(self):
        mech = trace_doc.read_mechanism(LAB)
        self.assertGreaterEqual(len(mech["blocks"]), 4)
        for _section, lines in mech["blocks"]:
            self.assertEqual(trace_doc.mermaid_lint(lines), [])

    def test_mechanism_cites_the_pinned_source_and_technique(self):
        text = read("mechanism.md")
        self.assertIn("metasploit-framework/tree/4.15.0", text)
        self.assertIn("T1105", text)

    def test_compose_builds_pinned_handler_and_keeps_isolation(self):
        c = read("docker-compose.yml")
        self.assertIn("build: ./handler-image", c)
        self.assertIn('network_mode: "service:victim"', c)
        self.assertIn("internal: true", c)
        self.assertIn("com.docker.network.bridge.inhibit_ipv4", c)
        self.assertNotIn("ports:", c)


class ProvenanceAndDocumentCarryToolVersion(unittest.TestCase):
    def lab(self, tmp):
        os.mkdir(os.path.join(tmp, "out"))
        with open(os.path.join(tmp, "mission.md"), "w") as f:
            f.write("# Mission: staging\n"
                    "- Scope: metasploit staging\n"
                    "- Tool version: metasploit-framework = 4.15.0\n"
                    "- Era: 2017-07\n"
                    "- Traces: attack.pcap — stage\n")
        with open(os.path.join(tmp, "out", "attack.pcap"), "wb") as f:
            f.write(b"pcap")

    def test_provenance_records_tool_version_and_era_from_the_brief(self):
        import tempfile
        tmp = tempfile.mkdtemp(prefix="cyberlab-msf-prov-")
        self.addCleanup(__import__("shutil").rmtree, tmp, True)
        self.lab(tmp)
        args = type("A", (), {"lab": tmp, "trace": "attack.pcap", "origin": "lab capture",
                              "generator": "x", "command": "cyberlab run <lab> attack",
                              "version": "test", "tools_image": "cyberlab/tools:local"})()
        with mock.patch.object(trace_doc, "capinfo", return_value={"Number of packets": "1"}), \
                mock.patch.object(trace_doc, "tool_versions", return_value="python3"), \
                mock.patch("sys.stdin", io.StringIO("{}")), mock.patch("sys.stdout"):
            trace_doc.cmd_provenance(args)
        with open(os.path.join(tmp, "out", "attack.provenance.json")) as f:
            prov = json.load(f)
        self.assertEqual(prov["tool_version"], "metasploit-framework = 4.15.0")
        self.assertEqual(prov["era"], "2017-07")

    def test_document_shows_the_tool_version(self):
        import tempfile
        tmp = tempfile.mkdtemp(prefix="cyberlab-msf-doc-")
        self.addCleanup(__import__("shutil").rmtree, tmp, True)
        self.lab(tmp)
        mission = trace_doc.read_mission(tmp)
        with mock.patch.object(trace_doc, "run", return_value=(0, "", "")):
            text = trace_doc.render(tmp, "attack.pcap", mission, {}, {}, "2026-12-04T00:00:00Z", "msf")
        self.assertIn("Tool version:", text)
        self.assertIn("4.15.0", text)
        self.assertIn("Era:", text)


if __name__ == "__main__":
    unittest.main()
