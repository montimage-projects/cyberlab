"""Static contract of the msf-live-session live-payload reference lab (issue #58).

Run from the repo root: python3 -m unittest discover -s tests
The live run needs the lab's operator image (msf-image/Dockerfile, the official Metasploit Framework
image pinned by tag and digest) built on a live-payload-approved host, so it is not exercised here. These cases pin the lab's shape: the opt-in markers, the hardened compose, and that
its resolved compose model passes the isolation policy under --runner --live-payload."""
import json
import os
import re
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
        "generator": {"build": {"context": "/abs/lab/msf-image", "dockerfile": "Dockerfile"},
                      "platform": "linux/amd64", "networks": {"lab": None},
                      "read_only": True, "cap_drop": ["ALL"],
                      "security_opt": ["no-new-privileges:true"],
                      "pids_limit": 512, "mem_limit": "1g", "cpus": "1.5", "tmpfs": ["/tmp", "/msf"],
                      "command": ["msfconsole", "-q", "-n", "-r", "/lab/operator.rc"],
                      "volumes": [{"type": "bind", "source": "/abs/lab/operator.rc",
                                   "target": "/lab/operator.rc", "read_only": True},
                                  {"type": "bind", "source": "/abs/lab/operator_session.rc",
                                   "target": "/lab/operator_session.rc", "read_only": True},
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

    def test_template_ships_an_example_not_an_opt_in(self):
        # The template must NOT self-opt-in: it ships LIVE-PAYLOAD.example, and an operator creates
        # LIVE-PAYLOAD only after the safety review (review: 'cyberlab new' self-opts-in otherwise).
        self.assertTrue(os.path.isfile(os.path.join(LAB, "LIVE-PAYLOAD.example")))
        self.assertFalse(os.path.isfile(os.path.join(LAB, "LIVE-PAYLOAD")),
                         "the template must not ship a LIVE-PAYLOAD opt-in file")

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

    def test_compose_matches_model(self):
        """MODEL stands in for 'docker compose config --format json' so the policy tests can run
        without Docker. Keep it faithful to docker-compose.yml, or those tests check a stale shape
        (review: MODEL dropped the operator_session.rc bind and there was no sync test)."""
        compose = self._read("docker-compose.yml")

        # (a) every bind-mount target (and its read-only flag) must match between the two.
        def binds(text):
            return {(m.group(1), bool(m.group(2)))
                    for m in re.finditer(r'"\s*\./[^":]+:(/[^":]+?)(:ro)?"', text)}

        model_binds = {(v["target"], bool(v.get("read_only")))
                       for svc in MODEL["services"].values() for v in svc.get("volumes", [])}
        self.assertEqual(binds(compose), model_binds,
                         "docker-compose.yml bind mounts and MODEL volumes have drifted")

        # (b) the hardening scalars of each payload service must match.
        def service_block(name):
            lines, keep, out = compose.splitlines(), False, []
            for ln in lines:
                if re.match(r"^  (\w+):", ln):
                    keep = ln.strip().startswith(name + ":")
                    if keep:
                        continue
                if keep and (ln.startswith("    ") or not ln.strip()):
                    out.append(ln)
                elif keep:
                    break
            return "\n".join(out)

        # (c) the image source of each payload service must match: the generator builds the lab's
        # own msf-image/, the victim pulls its image (review #70: no external Metasploit image).
        gen = service_block("generator")
        m = re.search(r"^\s*build:\s*\./([^\s#]+)", gen, re.M)
        self.assertIsNotNone(m, "generator does not build the lab's own image")
        self.assertEqual("/abs/lab/" + m.group(1), MODEL["services"]["generator"]["build"]["context"])
        self.assertNotIn("image:", gen)
        m = re.search(r"^\s*platform:\s*([^\s#]+)", gen, re.M)
        self.assertEqual(m and m.group(1), MODEL["services"]["generator"]["platform"])
        m = re.search(r"^\s*image:\s*([^\s#]+)", service_block("victim"), re.M)
        self.assertEqual(m and m.group(1), MODEL["services"]["victim"]["image"])

        for name in ("generator", "victim"):
            blk = service_block(name)
            svc = MODEL["services"][name]
            for key in ("pids_limit", "mem_limit", "cpus"):
                m = re.search(key + r':\s*"?([^"\s#]+)"?', blk)
                self.assertIsNotNone(m, f"{name} has no {key} in docker-compose.yml")
                self.assertEqual(m.group(1), str(svc[key]).strip('"'),
                                 f"{name}.{key} drifted between compose and MODEL")

    def test_operator_image_is_self_contained_and_pinned(self):
        """The lab builds its own operator image from the official Metasploit Framework image, pinned
        by tag AND digest; it never depends on an image another issue was to build (review #70)."""
        df = self._read(os.path.join("msf-image", "Dockerfile"))
        froms = [ln for ln in df.splitlines() if ln.startswith("FROM ")]
        self.assertEqual(len(froms), 1, froms)
        self.assertRegex(froms[0], r"metasploitframework/metasploit-framework:\d+\.\d+\.\d+@sha256:[0-9a-f]{64}$")
        self.assertIn("ENTRYPOINT []", df)            # upstream's adduser/su-exec entrypoint is cleared
        self.assertIn("setcap -r", df)                # file caps would make exec fail under cap_drop ALL
        self.assertIn("HOME=/msf", df)                # ~/.msf4 lands on the /msf tmpfs
        for name in ("docker-compose.yml", "mission.md", "mechanism.md", "expect.json",
                     os.path.join("payload", "README.md")):
            text = self._read(name)
            for stale in ("cyberlab/metasploit:local", "CYBERLAB_MSF_IMAGE", "issue #59", "#68"):
                self.assertNotIn(stale, text, f"{name} still names {stale}")

    def test_operator_scripts_drive_a_fixed_sequence(self):
        self.assertIn("multi/handler", self._read("operator.rc"))
        self.assertIn("reverse_tcp", self._read("operator.rc"))
        session = self._read("operator_session.rc")
        for cmd in ("sysinfo", "getuid", "download"):
            self.assertIn(cmd, session)
        # The shell commands run non-interactively (execute -f /bin/sh ...), not a bare interactive
        # 'shell' whose output never reaches the console (review: whoami/id went to the Meterpreter
        # console, not the shell).
        for cmd in ("whoami", "id"):
            self.assertIn(cmd, session)

    def test_download_runs_before_the_session_is_closed(self):
        # Review: the first 'exit' closed the session before 'download' ran. The download must come
        # before any exit, and there must be exactly one (final) exit.
        cmds = [ln.strip() for ln in self._read("operator_session.rc").splitlines()
                if ln.strip() and not ln.lstrip().startswith("#")]
        download_idx = next(i for i, c in enumerate(cmds) if c.startswith("download "))
        exit_idxs = [i for i, c in enumerate(cmds) if c == "exit" or c.startswith("exit ")]
        self.assertEqual(len(exit_idxs), 1, f"expected a single final exit, got {exit_idxs}: {cmds}")
        self.assertLess(download_idx, exit_idxs[0],
                        f"download must run before the session is closed: {cmds}")
        # no bare interactive 'shell' command (it would need its own matching exit)
        self.assertNotIn("shell", cmds, "a bare interactive 'shell' closes the channel ambiguously")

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
