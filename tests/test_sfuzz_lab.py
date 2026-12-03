"""Static checks for the pinned real-SFuzz lab (issue #35).

Run from the repo root: python3 -m unittest discover -s tests
These tests never start containers or send traffic."""
import json
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB = os.path.join(ROOT, "skills", "cyberlab", "assets", "labs", "sfuzz")
DOCKERFILE = os.path.join(LAB, "generator-image", "Dockerfile")
COMMIT = "9c01dab0806e16d8aaa981e8757d3868fe67a489"
SHA256 = "e31bf8831b85b53020c2d9835b7eefcf79bfe0120fdf6e9e43501c83f826bf78"


def read(path):
    with open(path) as f:
        return f.read()


class SfuzzLabStatic(unittest.TestCase):
    def test_generator_image_uses_pinned_source_archive_and_base(self):
        text = read(DOCKERFILE)
        self.assertIn("debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc", text)
        self.assertIn(f"ARG SFUZZ_COMMIT={COMMIT}", text)
        self.assertIn(f"ARG SFUZZ_SHA256={SHA256}", text)
        self.assertIn("ADD --checksum=sha256:${SFUZZ_SHA256}", text)
        self.assertIn(f"https://github.com/apconole/Simple-Fuzzer/archive/${{SFUZZ_COMMIT}}.tar.gz", text)
        self.assertIn('org.opencontainers.image.revision="${SFUZZ_COMMIT}"', text)
        self.assertIn('org.opencontainers.image.source="https://github.com/apconole/Simple-Fuzzer"', text)
        self.assertNotIn("git clone", text)
        self.assertNotIn("curl ", text)
        self.assertNotIn("wget ", text)

    def test_license_is_recorded(self):
        text = read(DOCKERFILE) + read(os.path.join(LAB, "mechanism.md"))
        self.assertIn("BSD 3-Clause", text)
        self.assertIn("LICENSING", text)
        self.assertIn("Aaron Conole", text)

    def test_modes_cover_tcp_udp_and_benign(self):
        script = read(os.path.join(LAB, "generator-image", "run_sfuzz.sh"))
        for mode in ("attack-tcp", "attack-udp", "benign"):
            self.assertIn(mode, script)
        self.assertIn('"$sfuzz" -T -S "$host" -p 80', script)
        self.assertIn('"$sfuzz" -U -S "$host" -p 51002', script)
        self.assertIn('echo "unknown mode: $mode" >&2', script)

    def test_udp_config_is_large_enough_to_fragment(self):
        udp = read(os.path.join(LAB, "generator-image", "sfuzz-udp.cfg"))
        self.assertIn("sequence=A", udp)
        self.assertIn("maxseqlen=4000", udp)
        self.assertNotIn("seqstep=", udp, "an unset seqstep defaults to one maximum-length sequence per block")
        self.assertGreaterEqual(udp.count("FUZZ\n--"), 3)

    def test_benign_configs_have_no_fuzz_marker(self):
        for name in ("sfuzz-benign-tcp.cfg", "sfuzz-benign-udp.cfg"):
            text = read(os.path.join(LAB, "generator-image", name))
            self.assertNotIn("FUZZ", text)
            self.assertNotIn("AREALLYBADSTRING", text)

    def test_expectations_check_transports_ports_and_udp_fragment_count(self):
        exp = json.loads(read(os.path.join(LAB, "expect.json")))
        self.assertEqual(set(exp["traces"]), {"attack-tcp.pcap", "attack-udp.pcap", "benign.pcap"})
        tcp = exp["traces"]["attack-tcp.pcap"]
        udp = exp["traces"]["attack-udp.pcap"]
        benign = exp["traces"]["benign.pcap"]
        self.assertTrue(any("tcp.dstport == 80" in e["filter"] for e in tcp))
        self.assertTrue(any("udp.dstport == 51002" in e["filter"] for e in udp))
        self.assertTrue(any("ip.frag_offset > 0" in e["filter"] and e.get("min", 0) >= 6 for e in udp))
        self.assertTrue(any("ip.flags.mf == 1 || ip.frag_offset > 0" in e["filter"] and e.get("min", 0) >= 9 for e in udp))
        self.assertTrue(any("udp.dstport == 51002" in e["filter"] for e in benign))
        self.assertTrue(any("ip.flags.mf == 1 || ip.frag_offset > 0" in e["filter"] and e.get("max") == 0 for e in benign))

    def test_capture_filter_keeps_non_initial_fragments(self):
        compose = read(os.path.join(LAB, "docker-compose.yml"))
        self.assertIn("udp port 51002", compose)
        self.assertIn("tcp port 80", compose)
        self.assertIn("ip[6] & 0x20 != 0", compose)
        self.assertIn("ip[6:2] & 0x1fff != 0", compose)
        self.assertIn("CYBERLAB_PROJECT_SUFFIX", compose)
        self.assertIn("CYBERLAB_SUBNET", compose)
        self.assertIn("198.51.100.128/28", compose)

    def test_mechanism_lists_every_upstream_mode_and_trace_coverage(self):
        text = read(os.path.join(LAB, "mechanism.md"))
        for token in ("`-T`", "`-U`", "`-O`", "`-u`", "`-d`", "attack-tcp.pcap", "attack-udp.pcap"):
            self.assertIn(token, text)
        self.assertIn("not traced", text)
        self.assertIn("Kitsune", text)


if __name__ == "__main__":
    unittest.main()
