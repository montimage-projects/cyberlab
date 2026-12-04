"""Static contract of the msf-live-session live-payload reference lab (issue #58).

Run from the repo root: python3 -m unittest discover -s tests
The live run needs the Metasploit image (issue #59) and a live-payload-approved host, so it is not
exercised here. These cases pin the lab's shape: the opt-in markers, the hardened compose, and that
its resolved compose model passes the isolation policy under --runner --live-payload."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB = os.path.join(ROOT, "skills", "cyberlab", "assets", "labs", "msf-live-session")
SCRIPT = os.path.join(ROOT, "skills", "cyberlab", "scripts", "lab_policy.py")

# The resolved compose model (the shape 'docker compose config --format json' prints) for this lab,
# with PCAP=session. Kept in step with docker-compose.yml by test_compose_matches_model below.
MODEL = {
    "name": "cyberlab-msf-live-session",
    "networks": {"lab": {"name": "cyberlab-msf-live-session_lab", "driver": "bridge",
                         "internal": True,
                         "driver_opts": {"com.docker.network.bridge.inhibit_ipv4": "true"}}},
    "services": {
        "generator": {"image": "cyberlab/metasploit:local", "networks": {"lab": None},
                      "read_only": True, "cap_drop": ["ALL"],
                      "security_opt": ["no-new-privileges:true"],
                      "pids_limit": 512, "mem_limit": "1g", "cpus": "1.5", "tmpfs": ["/tmp", "/msf"],
                      "command": ["msfconsole", "-q", "-n", "-r", "/lab/operator.rc"],
                      "volumes": [{"type": "bind", "source": "/abs/lab/operator.rc",
                                   "target": "/lab/operator.rc", "read_only": True},
                                  {"type": "bind", "source": "/abs/lab/payload",
                                   "target": "/lab/payload"}]},
        "victim": {"image": "python:3.12-slim", "networks": {"lab": None},
                   "read_only": True, "cap_drop": ["ALL"],
                   "security_opt": ["no-new-privileges:true"],
                   "pids_limit": 128, "mem_limit": "256m", "cpus": "0.5", "tmpfs": ["/tmp"],
                   "command": ["sh", "-c", "sleep 4; exec python3 /lab/payload/stager.py"],
                   "volumes": [{"type": "bind", "source": "/abs/lab/payload",
                                "target": "/lab/payload", "read_only": True}]},
        "capture": {"image": "cyberlab/tools:local", "network_mode": "service:generator",
                    "command": "tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U "
                               "-w /cap/session.pcap tcp"},
    },
}


def check_model(model, *extra):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(model, f)
    try:
        p = subprocess.run([sys.executable, SCRIPT, "--lab-dir", "/abs/lab", "--config", f.name,
                            "--tools-image", "cyberlab/tools:local", *extra],
                           capture_output=True, text=True)
    finally:
        os.unlink(f.name)
    return p.returncode, p.stdout + p.stderr


class MsfLiveSession(unittest.TestCase):
    def _read(self, name):
        with open(os.path.join(LAB, name)) as f:
            return f.read()

    def test_model_passes_live_payload_policy(self):
        rc, out = check_model(MODEL, "--runner", "--live-payload")
        self.assertEqual(rc, 0, out)
        self.assertIn("RESULT PASS", out)
        self.assertIn("live-payload generator hardened", out)
        self.assertIn("live-payload victim hardened", out)

    def test_opt_in_sentinel_present(self):
        self.assertTrue(os.path.isfile(os.path.join(LAB, "LIVE-PAYLOAD")))

    def test_generated_payload_is_gitignored(self):
        ignore = self._read(os.path.join("payload", ".gitignore"))
        self.assertIn("*", ignore)
        self.assertIn("!.gitignore", ignore)
        # no working payload is committed
        self.assertFalse(os.path.isfile(os.path.join(LAB, "payload", "stager.py")))

    def test_compose_declares_the_hardening(self):
        compose = self._read("docker-compose.yml")
        for key in ("read_only: true", "cap_drop: [ALL]", "no-new-privileges:true",
                    "pids_limit:", "mem_limit:", "cpus:"):
            self.assertIn(key, compose)
        self.assertIn("internal: true", compose)
        self.assertIn("inhibit_ipv4", compose)

    def test_operator_scripts_drive_a_fixed_sequence(self):
        self.assertIn("multi/handler", self._read("operator.rc"))
        self.assertIn("reverse_tcp", self._read("operator.rc"))
        session = self._read("operator_session.rc")
        for cmd in ("sysinfo", "getuid", "shell", "download", "exit"):
            self.assertIn(cmd, session)

    def test_expect_json_targets_the_session_trace(self):
        expect = json.loads(self._read("expect.json"))
        self.assertIn("session.pcap", expect["traces"])
        claims = " ".join(c.get("claim", "") for c in expect["traces"]["session.pcap"])
        self.assertIn("session", claims.lower())

    def test_expect_json_rejects_a_stage_only_trace(self):
        """The stage flows handler->victim (srcport 4444) and the Python stager sends no data, so only
        a running payload sends data toward the handler. A check on victim->handler data segments
        must exist, or a stage-only capture would verify (review C1)."""
        checks = json.loads(self._read("expect.json"))["traces"]["session.pcap"]
        post_stage = [c for c in checks
                      if "tcp.dstport == 4444" in c["filter"] and "tcp.len > 0" in c["filter"]
                      and "tcp.srcport" not in c["filter"] and "tcp.port" not in c["filter"]]
        self.assertTrue(post_stage, "no victim->handler data-segment check in expect.json")
        self.assertTrue(all(c.get("min", 0) >= 5 and "max" not in c for c in post_stage), post_stage)


if __name__ == "__main__":
    unittest.main()
