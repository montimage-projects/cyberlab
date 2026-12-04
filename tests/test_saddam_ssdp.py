"""Static and unit checks for the Saddam SSDP reflection lab (issue #36).

Run from the repo root: python3 -m unittest discover -s tests
These tests never send traffic."""
import importlib.util
import json
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB = os.path.join(ROOT, "skills", "cyberlab", "assets", "labs", "saddam-ssdp")
sys.path.insert(0, os.path.join(ROOT, "skills", "cyberlab", "scripts"))
import trace_doc
import verify


def load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(LAB, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def read(name):
    with open(os.path.join(LAB, name)) as f:
        return f.read()


class Provenance(unittest.TestCase):
    def test_generator_image_pins_python27_base_and_both_source_archives(self):
        text = read(os.path.join("generator-image", "Dockerfile"))
        self.assertIn("python:2.7.18-slim-buster@sha256:6c1ffdff", text)
        self.assertIn("ADD --checksum=sha256:${SADDAM_SHA256}", text)
        self.assertIn("5e3a67b2d5af277b361278f70a6b07f7df3ccf09", text)
        self.assertIn("fc1c440bd677e003484176282384c7018892fd368bbe79f10bdad91eb18704c0", text)
        self.assertIn("ADD --checksum=sha256:${PINJECT_SHA256}", text)
        self.assertIn("a7e4f9120eafcebbe8701d52adf3627ee2c82a86", text)
        self.assertIn("cb9292bb2e58107045c649ce217e70a1ab48bc5865499725d7bf8830712bae8e", text)
        self.assertIn("org.opencontainers.image.revision", text)
        self.assertIn("org.opencontainers.image.source", text)
        self.assertIn("Apache-2.0 AND MIT", text)

    def test_victim_and_reflector_images_are_digest_pinned(self):
        compose = read("docker-compose.yml")
        pinned = "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
        self.assertEqual(compose.count(pinned), 2)
        self.assertNotIn("image: python:3.12-slim\n", compose)

    def test_driver_caps_one_thread_rate_and_duration(self):
        text = read("saddam_driver.py")
        self.assertIn("Saddam.DDoS(socket.gethostbyname(VICTIM_IP), 1, None, event)", text)
        self.assertIn('ATTACK_DURATION = min(float(os.environ.get("ATTACK_DURATION", "5")), 5.0)', text)
        self.assertIn('ATTACK_INTERVAL = max(float(os.environ.get("ATTACK_INTERVAL", "0.1")), 0.1)', text)
        self.assertIn("time.sleep(ATTACK_INTERVAL)", text)
        mission = read("mission.md")
        self.assertIn("one thread, 10 packets/s for 5 s", mission)
        self.assertIn("at most 50 spoofed requests", mission)


class Expectations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(LAB, "expect.json")) as f:
            cls.expect = json.load(f)

    def test_attack_checks_spoofed_source_response_count_and_ratio(self):
        attack = self.expect["traces"]["attack.pcap"]
        spoof = 'udp.dstport == 1900 && ip.src == 198.51.100.50 && ip.dst == 198.51.100.51 && udp.payload contains "M-SEARCH"'
        responses = "udp.srcport == 1900 && ip.src == 198.51.100.51 && ip.dst == 198.51.100.50 && !icmp"
        self.assertTrue(any(e["filter"] == spoof and e.get("min", 0) >= 20 for e in attack))
        self.assertTrue(any(e["filter"] == responses and e.get("min", 0) >= 20 for e in attack))
        ratio = next(e for e in attack if e.get("ratio_filter") == spoof)
        self.assertEqual(ratio["filter"], responses)
        self.assertEqual(ratio["ratio_field"], "udp.length")
        self.assertGreaterEqual(ratio["min"], 2)

    def test_benign_requires_one_victim_multicast_and_no_spoofed_unicast(self):
        benign = self.expect["traces"]["benign.pcap"]
        multicast = next(e for e in benign if "ip.dst == 239.255.255.250" in e["filter"])
        self.assertEqual((multicast.get("min"), multicast.get("max")), (1, 1))
        self.assertIn("ip.src == 198.51.100.50", multicast["filter"])
        self.assertTrue(any(e.get("max") == 0 and "ip.dst == 198.51.100.51" in e["filter"] for e in benign))

    def test_verify_ratio_filter_is_additive_and_sums_field_values(self):
        self.assertIn("ratio_filter", verify.KEYS)
        output = "100\n50\n"
        with mock.patch.object(verify, "run", return_value=(0, output, "")):
            total, frames, err = verify.field_sum("x.pcap", "udp", "udp.length")
        self.assertIsNone(err)
        self.assertEqual((total, frames), (150.0, 2))


class MechanismAndResponders(unittest.TestCase):
    def test_roles_name_attacker_reflector_and_victim(self):
        mech = trace_doc.read_mechanism(LAB)
        attack = dict(mech["roles"].get("attack.pcap", []))
        self.assertEqual(attack, {"Attacker": "generator", "Reflector": "reflector", "Victim": "victim"})
        benign = dict(mech["roles"].get("benign.pcap", []))
        self.assertEqual(benign, {"Victim": "victim", "Reflector": "reflector"})

    def test_mermaid_blocks_pass_the_repo_lint(self):
        mech = trace_doc.read_mechanism(LAB)
        self.assertGreaterEqual(len(mech["blocks"]), 2)
        for _section, lines in mech["blocks"]:
            self.assertEqual(trace_doc.mermaid_lint(lines), [])

    def test_responder_joins_ssdp_multicast_and_amplifies_msearch(self):
        mod = load("ssdp_responder")
        self.assertEqual(mod.PORT, 1900)
        self.assertEqual(mod.GROUP, "239.255.255.250")
        self.assertGreater(len(mod.RESPONSE), 250)
        self.assertIn(b"ST: ssdp:all", mod.RESPONSE)

    def test_benign_victim_uses_exactly_one_multicast_msearch(self):
        mod = load("victim_runner")
        self.assertIn(b"M-SEARCH * HTTP/1.1", mod.MSEARCH)
        self.assertIn(b"HOST: 239.255.255.250:1900", mod.MSEARCH)

    def test_capture_is_on_the_reflector_namespace(self):
        compose = read("docker-compose.yml")
        self.assertIn('network_mode: "service:reflector"', compose)
        prov = {"services": {"capture": {"network_mode": "service:reflector"}}}
        self.assertEqual(trace_doc.capture_namespace(prov), "reflector")


if __name__ == "__main__":
    unittest.main()
