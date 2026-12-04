"""Fake-WAN pools in the lab isolation policy (skills/cyberlab/scripts/lab_policy.py), issue #20.

Run from the repo root: python3 -m unittest discover -s tests
Each case feeds a resolved compose model (the shape `docker compose config --format json` prints,
taken from a real lab) to the script and checks its exit code and FAIL lines."""
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "skills", "cyberlab", "scripts", "lab_policy.py")
INHIBIT = "com.docker.network.bridge.inhibit_ipv4"

BASE = {
    "name": "cyberlab-t",
    "networks": {"lab": {"name": "cyberlab-t_lab", "driver": "bridge", "internal": True,
                         "driver_opts": {INHIBIT: "true"}}},
    "services": {
        "victim": {"image": "nginx:1.27-alpine", "networks": {"lab": None}},
        "generator": {"image": "python:3.12-slim", "networks": {"lab": None}},
    },
}


def lab(ipam=None, victim=None, generator=None, **net):
    """BASE with the lab network's ipam and extra keys, and each service's network options."""
    cfg = copy.deepcopy(BASE)
    if ipam is not None:
        cfg["networks"]["lab"]["ipam"] = ipam
    cfg["networks"]["lab"].update(net)
    if victim is not None:
        cfg["services"]["victim"]["networks"] = {"lab": victim}
    if generator is not None:
        cfg["services"]["generator"]["networks"] = {"lab": generator}
    return cfg


def pool(**kw):
    return {"config": [kw]}


def check(cfg):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(cfg, f)
    try:
        p = subprocess.run([sys.executable, SCRIPT, "--lab-dir", "/abs/lab", "--config", f.name],
                           capture_output=True, text=True)
    finally:
        os.unlink(f.name)
    return p.returncode, p.stdout + p.stderr


class Accepted(unittest.TestCase):
    def assertPass(self, cfg):
        rc, out = check(cfg)
        self.assertEqual(rc, 0, out)
        self.assertIn("RESULT PASS", out)
        return out

    def test_lab_without_ipam_still_passes(self):
        out = self.assertPass(lab())
        self.assertIn("PASS network lab internal", out)

    def test_testnet_pool_with_pinned_addresses(self):
        out = self.assertPass(lab(pool(subnet="203.0.113.0/24"),
                                  victim={"ipv4_address": "203.0.113.10"}, generator={"ipv4_address": "203.0.113.32"}))
        self.assertIn("fake-WAN subnet 203.0.113.0/24", out)

    def test_every_testnet_range_and_a_narrower_pool(self):
        for subnet in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.32/29"):
            with self.subTest(subnet=subnet):
                self.assertPass(lab(pool(subnet=subnet)))

    def test_default_driver_gateway_and_ip_range(self):
        self.assertPass(lab({"driver": "default", "config": [
            {"subnet": "203.0.113.0/24", "gateway": "203.0.113.254", "ip_range": "203.0.113.128/25"}]},
            generator={"ipv4_address": "203.0.113.1"}))

    def test_pool_with_only_some_services_pinned(self):
        self.assertPass(lab(pool(subnet="198.51.100.0/24"), generator={"ipv4_address": "198.51.100.7", "aliases": ["c2"]}))


class Rejected(unittest.TestCase):
    def assertFail(self, cfg, *needles):
        rc, out = check(cfg)
        self.assertEqual(rc, 2, out)
        self.assertIn("RESULT FAIL", out)
        for n in needles:
            self.assertIn(n, out)
        return out

    def test_public_and_private_subnets(self):
        for subnet in ("66.179.31.0/24", "1.1.1.0/24", "10.0.0.0/24", "172.30.0.0/16", "192.168.56.0/24"):
            with self.subTest(subnet=subnet):
                self.assertFail(lab(pool(subnet=subnet)), "outside the TEST-NET ranges")

    def test_host_critical_ranges(self):
        for subnet in ("127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "0.0.0.0/8", "240.0.0.0/4"):
            with self.subTest(subnet=subnet):
                self.assertFail(lab(pool(subnet=subnet)), "outside the TEST-NET ranges")

    def test_pool_wider_than_a_testnet_range(self):
        self.assertFail(lab(pool(subnet="203.0.112.0/23")), "outside the TEST-NET ranges")

    def test_host_bits_and_garbage_subnets(self):
        for subnet in ("203.0.113.5/24", "not-a-net", ""):
            with self.subTest(subnet=subnet):
                self.assertFail(lab(pool(subnet=subnet)), "is not a network address")

    def test_ipv6_pool(self):
        self.assertFail(lab(pool(subnet="2001:db8::/64")), "outside the TEST-NET ranges")

    def test_ipam_driver_options_and_extra_keys(self):
        self.assertFail(lab({"driver": "dhcp", "config": [{"subnet": "203.0.113.0/24"}]}), "ipam driver dhcp")
        self.assertFail(lab({"config": [{"subnet": "203.0.113.0/24"}], "options": {"x": "y"}}), "ipam key(s) ['options']")
        self.assertFail(lab(pool(subnet="203.0.113.0/24", aux_addresses={"h": "203.0.113.9"})),
                        "ipam config key(s) ['aux_addresses']")

    def test_zero_or_several_pools(self):
        self.assertFail(lab({"config": []}), "exactly one config entry")
        self.assertFail(lab({"config": [{"subnet": "203.0.113.0/24"}, {"subnet": "198.51.100.0/24"}]}),
                        "exactly one config entry")

    def test_gateway_and_ip_range_outside_the_subnet(self):
        self.assertFail(lab(pool(subnet="203.0.113.0/24", gateway="198.51.100.1")), "ipam gateway 198.51.100.1 is outside")
        self.assertFail(lab(pool(subnet="203.0.113.0/25", ip_range="203.0.113.128/25")), "ipam ip_range 203.0.113.128/25 is outside")

    def test_pinned_address_outside_its_pool(self):
        self.assertFail(lab(pool(subnet="203.0.113.0/24"), generator={"ipv4_address": "66.179.31.32"}),
                        "service generator", "not a usable host address of 203.0.113.0/24")

    def test_pinned_network_or_broadcast_address(self):
        for addr in ("203.0.113.0", "203.0.113.255"):
            with self.subTest(addr=addr):
                self.assertFail(lab(pool(subnet="203.0.113.0/24"), generator={"ipv4_address": addr}),
                                "not a usable host address")

    def test_pinned_address_without_a_pool(self):
        self.assertFail(lab(generator={"ipv4_address": "203.0.113.32"}), "has no valid fake-WAN ipam subnet")

    def test_isolation_is_not_relaxed_by_a_pool(self):
        """A valid fake-WAN pool never excuses a network that is not internal or keeps a host address."""
        self.assertFail(lab(pool(subnet="203.0.113.0/24"), internal=False), "internal is not true")
        self.assertFail(lab(pool(subnet="203.0.113.0/24"), driver_opts={}), f"{INHIBIT} is not \"true\"")


def check_live(cfg):
    """As check(), with --live-payload so the hardening checklist runs."""
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(cfg, f)
    try:
        p = subprocess.run([sys.executable, SCRIPT, "--lab-dir", "/abs/lab", "--config", f.name,
                            "--tools-image", "cyberlab/tools:local", "--live-payload"],
                           capture_output=True, text=True)
    finally:
        os.unlink(f.name)
    return p.returncode, p.stdout + p.stderr


HARD = {"read_only": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
        "pids_limit": 200, "mem_limit": "512m", "cpus": "1.0", "tmpfs": ["/tmp"],
        "networks": {"lab": None}}


def live_lab(victim=None, generator=None, capture=True):
    """A hardened live-payload model: victim + generator carry HARD; an optional capture sidecar
    (tools image, shares the victim namespace) is exempt from the checklist."""
    cfg = copy.deepcopy(BASE)
    cfg["services"]["victim"] = copy.deepcopy(victim if victim is not None else {**HARD, "image": "cyberlab-msf-victim:local"})
    cfg["services"]["generator"] = copy.deepcopy(generator if generator is not None else {**HARD, "image": "cyberlab/metasploit:local"})
    if capture:
        cfg["services"]["capture"] = {"image": "cyberlab/tools:local", "network_mode": "service:victim",
                                      "command": "tcpdump -w /cap/attack.pcap"}
    return cfg


class LivePayload(unittest.TestCase):
    def assertLivePass(self, cfg, *needles):
        rc, out = check_live(cfg)
        self.assertEqual(rc, 0, out)
        self.assertIn("RESULT PASS", out)
        for n in needles:
            self.assertIn(n, out)
        return out

    def assertLiveFail(self, cfg, *needles):
        rc, out = check_live(cfg)
        self.assertEqual(rc, 2, out)
        self.assertIn("RESULT FAIL", out)
        for n in needles:
            self.assertIn(n, out)
        return out

    def test_fully_hardened_lab_passes(self):
        out = self.assertLivePass(live_lab())
        self.assertIn("live-payload victim hardened", out)
        self.assertIn("live-payload generator hardened", out)

    def test_capture_sidecar_is_exempt(self):
        """The capture service shares the victim namespace and need not carry the checklist."""
        self.assertLivePass(live_lab())  # capture is unhardened but exempt

    def test_default_lab_is_rejected_under_live_payload(self):
        """The ordinary BASE model (no hardening) must not run a live payload."""
        self.assertLiveFail(BASE, "is not read_only", "does not cap_drop ALL", "sets no positive pids_limit")

    def test_each_missing_control_fails(self):
        cases = {
            "read_only": ("is not read_only", {"read_only": False}),
            "cap_drop": ("does not cap_drop ALL", {"cap_drop": []}),
            "no-new-privileges": ("does not set no-new-privileges", {"security_opt": []}),
            "pids_limit": ("sets no positive pids_limit", {"pids_limit": 0}),
            "mem_limit": ("sets no positive mem_limit", {"mem_limit": ""}),
            "cpus": ("sets no positive cpus bound", {"cpus": ""}),
        }
        for label, (needle, override) in cases.items():
            with self.subTest(control=label):
                self.assertLiveFail(live_lab(victim={**HARD, "image": "v", **override}), needle)

    def test_unlimited_and_negative_limits_are_rejected(self):
        """Docker reads pids_limit: -1 (and 0) as unlimited, and bool(-1) is True, so the old
        'if not svc.get(...)' accepted them. mem_limit/cpus had the same weakness (review)."""
        cases = {
            "pids_limit": ("sets no positive pids_limit", [-1, 0, "5", 1.5, True]),
            "mem_limit": ("sets no positive mem_limit", [-1, 0, "0", "-1", "nonsense", "0m"]),
            "cpus": ("sets no positive cpus bound", [-1, 0, "0", "-1", "-0.5", "x"]),
        }
        for key, (needle, bad_values) in cases.items():
            for bad in bad_values:
                with self.subTest(control=key, value=bad):
                    self.assertLiveFail(live_lab(victim={**HARD, "image": "v", key: bad}), needle)

    def test_valid_limit_shapes_pass(self):
        """A positive int pids_limit, a sized mem_limit and a fractional cpus all pass."""
        for override in ({"pids_limit": 512}, {"mem_limit": 1073741824}, {"mem_limit": "256m"},
                         {"cpus": "1.5"}, {"cpus": 0.5}):
            with self.subTest(override=override):
                self.assertLivePass(live_lab(victim={**HARD, "image": "v", **override}))

    def test_seccomp_unconfined_is_rejected(self):
        self.assertLiveFail(live_lab(victim={**HARD, "image": "v",
                                             "security_opt": ["no-new-privileges:true", "seccomp=unconfined"]}),
                            "runs seccomp=unconfined")

    def test_cap_add_is_rejected(self):
        self.assertLiveFail(live_lab(victim={**HARD, "image": "v", "cap_add": ["NET_RAW"]}),
                            "must not have")

    def test_other_security_opts_are_rejected_under_live_payload(self):
        """Only no-new-privileges is allowed: apparmor/systempaths/label/custom seccomp all fail."""
        for opt in ("apparmor=unconfined", "apparmor:unconfined", "systempaths=unconfined",
                    "label=disable", "label:type:spc_t", "seccomp=/abs/lab/profile.json"):
            with self.subTest(opt=opt):
                self.assertLiveFail(live_lab(victim={**HARD, "image": "v",
                                                     "security_opt": ["no-new-privileges:true", opt]}),
                                    "outside the live-payload allowlist", "is not allowed")

    def test_service_sharing_a_namespace_is_not_exempt(self):
        """Only the runner's capture sidecar is exempt: another network_mode service:<x> container
        running the payload unhardened must fail."""
        cfg = live_lab()
        cfg["services"]["stager"] = {"image": "python:3.12-slim", "network_mode": "service:victim",
                                     "command": ["python3", "/lab/payload/stager.py"]}
        self.assertLiveFail(cfg, "live-payload stager", "is not read_only")

    def test_capture_impostor_is_not_exempt(self):
        """A service named capture that is not tcpdump in the tools image must carry the checklist."""
        for override in ({"image": "python:3.12-slim"},
                         {"command": ["python3", "/lab/payload/stager.py"]},
                         {"volumes": [{"type": "bind", "source": "/abs/lab/payload", "target": "/p"}]}):
            with self.subTest(override=override):
                cfg = live_lab()
                cfg["services"]["capture"].update(override)
                self.assertLiveFail(cfg, "live-payload capture", "is not read_only")

    def test_hardening_keys_allowed_without_live_payload(self):
        """The hardening keys are allowed in the normal policy too (no --live-payload)."""
        rc, out = check(live_lab(capture=False))
        self.assertEqual(rc, 0, out)
        self.assertIn("RESULT PASS", out)


class SecurityOpt(unittest.TestCase):
    """security_opt is checked for every lab, not only under --live-payload (review R1)."""

    def test_no_new_privileges_is_allowed(self):
        cfg = copy.deepcopy(BASE)
        cfg["services"]["victim"]["security_opt"] = ["no-new-privileges:true"]
        rc, out = check(cfg)
        self.assertEqual(rc, 0, out)

    def test_weakening_opts_are_rejected_in_an_ordinary_lab(self):
        for opt in ("seccomp=unconfined", "seccomp:unconfined", "apparmor=unconfined",
                    "systempaths=unconfined", "label=disable", "label=type:spc_t",
                    "seccomp=/abs/lab/profile.json", "apparmor=custom-profile",
                    "no-new-privileges=false"):
            with self.subTest(opt=opt):
                cfg = copy.deepcopy(BASE)
                cfg["services"]["victim"]["security_opt"] = [opt]
                rc, out = check(cfg)
                self.assertEqual(rc, 2, out)
                self.assertIn("security_opt", out)
                self.assertIn("is not allowed", out)


if __name__ == "__main__":
    unittest.main()
