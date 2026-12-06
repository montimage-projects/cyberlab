"""Pinned source-archive provenance and Dockerfile fetch warnings (issue #30).

Run from the repo root: python3 -m unittest discover -s tests
"""
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

TESTS = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(TESTS, "..", "skills", "cyberlab", "scripts")
sys.path.insert(0, SCRIPTS)
import dockerfile_sources
import trace_doc

POLICY = os.path.join(SCRIPTS, "lab_policy.py")
INHIBIT = "com.docker.network.bridge.inhibit_ipv4"
URL = "https://github.com/example/tool/archive/0123456789abcdef0123456789abcdef01234567.tar.gz"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
SUM = "sha256:" + "a" * 64


def mission():
    return {"goal": "", "fields": {}, "traces": {}, "log": []}


class DockerfileSourceParsing(unittest.TestCase):
    def test_add_checksum_oci_labels_and_arg_substitution(self):
        text = """# source build
ARG COMMIT=deadbeef
ARG ARCHIVE_SHA256={sum_without_prefix}
FROM scratch
ADD --checksum=sha256:${{ARCHIVE_SHA256}} https://github.com/example/tool/archive/${{COMMIT}}.tar.gz /src/
LABEL org.opencontainers.image.revision="${{COMMIT}}" \\
      org.opencontainers.image.source="https://github.com/example/tool"
""".format(sum_without_prefix="a" * 64)
        parsed = dockerfile_sources.parse_dockerfile_text(text, {"COMMIT": COMMIT})
        self.assertEqual(parsed["adds"], [{"url": URL, "checksum": SUM, "line": 5}])
        self.assertEqual(parsed["labels"], {
            "org.opencontainers.image.revision": COMMIT,
            "org.opencontainers.image.source": "https://github.com/example/tool",
        })
        self.assertTrue(parsed["has_checksum"])
        self.assertEqual(parsed["run_fetches"], [])

    def test_unpinned_add_and_run_fetchers_are_found(self):
        parsed = dockerfile_sources.parse_dockerfile_text("""FROM scratch
ADD https://example.org/tool.tar.gz /src/
RUN git clone https://example.org/repo.git /repo \\
    && curl -fsSLO https://example.org/x.tgz \\
    && wget -q https://example.org/y.tgz
""")
        self.assertEqual(parsed["adds"][0]["checksum"], None)
        self.assertFalse(parsed["has_checksum"])
        self.assertEqual([f["tool"] for f in parsed["run_fetches"]], ["git clone"])

    def test_fetch_in_continuation_comment_and_heredoc_is_found(self):
        parsed = dockerfile_sources.parse_dockerfile_text("""FROM scratch
RUN set -e; \\
    # fetch the source
    git clone https://example.org/repo.git /repo
RUN <<EOT
curl -fsSLO https://example.org/x.tgz
EOT
""")
        self.assertEqual([f["tool"] for f in parsed["run_fetches"]], ["git clone", "curl"])

    def test_a_pinned_curl_package_is_not_a_fetch(self):
        parsed = dockerfile_sources.parse_dockerfile_text("""FROM scratch
RUN apt-get update && apt-get install -y --no-install-recommends \\
      curl=7.88.1-10+deb12u15 wget=1.21.3-1+b2 \\
    && apk add 'curl~8.9'
""")
        self.assertEqual(parsed["run_fetches"], [])
        parsed = dockerfile_sources.parse_dockerfile_text("FROM scratch\nRUN curl -fsSLO https://example.org/x.tgz\n")
        self.assertEqual([f["tool"] for f in parsed["run_fetches"]], ["curl"])

    def test_null_build_arg_stays_unresolved_instead_of_becoming_none(self):
        parsed = dockerfile_sources.parse_dockerfile_text("ARG V\nADD https://example.org/$V.tgz /src/\n", {"V": None})
        self.assertEqual(parsed["adds"][0]["url"], "https://example.org/$V.tgz")


class PolicyWarnings(unittest.TestCase):
    def setUp(self):
        self.lab = tempfile.mkdtemp(prefix="cyberlab-source-policy-")
        self.addCleanup(shutil.rmtree, self.lab, True)
        self.context = os.path.join(self.lab, "tool-image")
        os.mkdir(self.context)

    def dockerfile(self, text):
        with open(os.path.join(self.context, "Dockerfile"), "w") as f:
            f.write(text)

    def check(self):
        cfg = {
            "name": "cyberlab-source",
            "networks": {"lab": {"name": "cyberlab-source_lab", "driver": "bridge", "internal": True,
                                 "driver_opts": {INHIBIT: "true"}}},
            "services": {
                "victim": {"image": "nginx:1.27-alpine", "networks": {"lab": None}},
                "generator": {"build": {"context": self.context}, "networks": {"lab": None}},
            },
        }
        p = subprocess.run([sys.executable, POLICY, "--lab-dir", self.lab], input=json.dumps(cfg),
                           capture_output=True, text=True)
        return p.returncode, p.stdout + p.stderr

    def test_warns_on_add_url_without_checksum(self):
        self.dockerfile("FROM scratch\nADD https://example.org/tool.tar.gz /src/\n")
        rc, out = self.check()
        self.assertEqual(rc, 0, out)
        self.assertIn("WARN service generator", out)
        self.assertIn("ADD https://example.org/tool.tar.gz without --checksum", out)
        self.assertIn("RESULT PASS", out)

    def test_warns_on_run_fetch_when_no_checksum_is_pinned(self):
        self.dockerfile("FROM scratch\nRUN git clone https://example.org/tool.git /src/tool\n")
        rc, out = self.check()
        self.assertEqual(rc, 0, out)
        self.assertIn("RUN fetches with git clone", out)
        self.assertIn("pins no checksum", out)

    def test_no_run_fetch_warning_when_the_dockerfile_pins_a_checksum(self):
        self.dockerfile(f"FROM scratch\nADD --checksum={SUM} https://example.org/tool.tar.gz /src/\nRUN curl -fsSLO https://example.org/ca.crt\n")
        rc, out = self.check()
        self.assertEqual(rc, 0, out)
        self.assertNotIn("RUN fetches", out)

    def test_missing_dockerfile_is_a_warning_not_a_crash(self):
        rc, out = self.check()
        self.assertEqual(rc, 0, out)
        self.assertIn("missing or unreadable", out)


class ProvenanceAndDocument(unittest.TestCase):
    def lab(self):
        d = tempfile.mkdtemp(prefix="cyberlab-source-prov-")
        self.addCleanup(shutil.rmtree, d, True)
        os.mkdir(os.path.join(d, "out"))
        context = os.path.join(d, "tool-image")
        os.mkdir(context)
        with open(os.path.join(context, "Dockerfile"), "w") as f:
            f.write(f"""FROM scratch
ADD --checksum={SUM} {URL} /src/
LABEL org.opencontainers.image.revision="{COMMIT}" org.opencontainers.image.source="https://github.com/example/tool"
""")
        with open(os.path.join(d, "out", "attack.pcap"), "wb") as f:
            f.write(b"pcap")
        return d, context

    def provenance(self, lab, context):
        ctx = {
            "lab_name": "source-lab", "lab_host_dir": lab, "inspect": [], "image_ids": [],
            "compose": {"services": {"generator": {"image": "cyberlab-source-generator",
                        "build": {"context": context, "dockerfile": "Dockerfile"}}}},
        }
        args = type("Args", (), {"lab": lab, "trace": "attack.pcap", "origin": "lab capture",
                                 "generator": "x", "command": "cyberlab run <lab> attack", "version": "test",
                                 "tools_image": "cyberlab/tools:local"})()
        with mock.patch.object(trace_doc, "capinfo", return_value={"Number of packets": "1"}), \
                mock.patch.object(trace_doc, "tool_versions", return_value="python3"), \
                mock.patch("sys.stdin", io.StringIO(json.dumps(ctx))), mock.patch("sys.stdout"):
            trace_doc.cmd_provenance(args)
        with open(os.path.join(lab, "out", "attack.provenance.json")) as f:
            return json.load(f)

    def test_provenance_records_archives_and_oci_labels_per_built_service(self):
        lab, context = self.lab()
        prov = self.provenance(lab, context)
        svc = prov["services"]["generator"]
        self.assertEqual(svc["source_archives"], [{"url": URL, "checksum": SUM, "line": 2}])
        self.assertEqual(svc["source_labels"]["org.opencontainers.image.revision"], COMMIT)
        self.assertEqual(svc["source_labels"]["org.opencontainers.image.source"], "https://github.com/example/tool")

    def test_document_lists_source_build_inputs_under_how_generated(self):
        lab, context = self.lab()
        self.provenance(lab, context)
        with mock.patch.object(trace_doc, "run", return_value=(0, "", "")):
            text = trace_doc.render(lab, "attack.pcap", mission(), {}, {}, "2026-12-02T00:00:00Z", "source-lab", {}, [])
        how = text.index("## How it was generated")
        self.assertLess(how, text.index(URL))
        self.assertIn("Source-build inputs recorded", text)
        self.assertIn(SUM, text)
        self.assertIn(COMMIT, text)
        self.assertIn("https://github.com/example/tool", text)


if __name__ == "__main__":
    unittest.main()
