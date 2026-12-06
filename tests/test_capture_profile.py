"""capture_profile.py: the capture profiles that cyberlab profile writes (checksum-bad, pcapng,
snaplen-N, ts-ns, the rule-test set), checked byte by byte on craft_pcap.py traces.

Run from the repo root: python3 -m unittest discover -s tests
Only lab-style or crafted traffic is used here, never an evaluation capture (issue #55's invariant)."""
import contextlib
import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

TESTS = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(TESTS, "..", "skills", "cyberlab", "scripts")
REFS = os.path.join(TESTS, "..", "skills", "cyberlab", "references")
sys.path.insert(0, SCRIPTS)
import capture_profile as cp  # noqa: E402

CRAFT = os.path.join(SCRIPTS, "craft_pcap.py")


def craft(path, *args):
    subprocess.run([sys.executable, CRAFT, "--out", path, *args], check=True, capture_output=True)


def load(path):
    with open(path) as f:
        return json.load(f)


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def ones(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s


def l4_valid(frame):
    """True when the frame's IPv4/IPv6 TCP/UDP checksum verifies (Ethernet frames only)."""
    etype = struct.unpack("!H", frame[12:14])[0]
    if etype == 0x0800:
        ihl = (frame[14] & 0x0F) * 4
        total = struct.unpack("!H", frame[16:18])[0]
        proto = frame[23]
        seg = frame[14 + ihl:14 + total]
        pseudo = frame[26:34] + struct.pack("!BBH", 0, proto, len(seg))
    else:
        plen = struct.unpack("!H", frame[18:20])[0]
        proto = frame[20]
        seg = frame[54:54 + plen]
        pseudo = frame[22:54] + struct.pack("!IxxxB", len(seg), proto)
    return ones(pseudo + seg) == 0xFFFF


def ipv6_udp_pcap(path):
    """One Ethernet/IPv6/UDP frame with a right checksum, as a classic pcap."""
    src, dst = bytes.fromhex("fd00" + "00" * 13 + "01"), bytes.fromhex("fd00" + "00" * 13 + "02")
    payload = b"hello"
    udp = struct.pack("!HHHH", 40000, 53, 8 + len(payload), 0) + payload
    pseudo = src + dst + struct.pack("!IxxxB", len(udp), 17)
    csum = (~ones(pseudo + udp)) & 0xFFFF or 0xFFFF
    udp = udp[:6] + struct.pack("!H", csum) + udp[8:]
    ip6 = struct.pack("!IHBB", 6 << 28, len(udp), 17, 64) + src + dst
    frame = bytes.fromhex("020000000002020000000001") + b"\x86\xdd" + ip6 + udp
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", cp.MAGIC_US, 2, 4, 0, 0, 65535, 1))
        f.write(struct.pack("<IIII", 1700000000, 5, len(frame), len(frame)) + frame)


def pcapng_blocks(path):
    with open(path, "rb") as f:
        raw = f.read()
    blocks, off = [], 0
    while off < len(raw):
        btype, n = struct.unpack("<II", raw[off:off + 8])
        assert struct.unpack("<I", raw[off + n - 4:off + n])[0] == n, "trailing block length differs"
        blocks.append((btype, raw[off + 8:off + n - 4]))
        off += n
    return blocks


class Lab:
    """A lab directory whose out/ holds verified traces with provenance, as run/craft leave it."""

    def __init__(self, root):
        self.dir = os.path.join(root, "lab")
        self.out = os.path.join(self.dir, "out")
        os.makedirs(self.out)
        self.traces = {}

    def add(self, name, maker, ok=True):
        path = os.path.join(self.out, name)
        maker(path)
        with open(os.path.join(self.out, name[:-5] + ".provenance.json"), "w") as f:
            json.dump({"trace": name, "origin": "crafted (synthetic)", "sha256": sha(path), "frames": 1}, f)
        self.traces[name] = [{"filter": "frame"}]
        verify = {}
        vpath = os.path.join(self.out, "verify.json")
        if os.path.isfile(vpath):
            with open(vpath) as f:
                verify = json.load(f)
        verify[name] = {"checks": [{"ok": True, "check": "link type"}, {"ok": ok, "check": "count"}]}
        with open(vpath, "w") as f:
            json.dump(verify, f)
        with open(os.path.join(self.dir, "expect.json"), "w") as f:
            json.dump({"traces": self.traces}, f)
        return path

    def profiled(self, spec, name):
        return os.path.join(self.out, "profiles", spec, name)


class CaptureProfiles(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cyberlab-profile-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.lab = Lab(self.tmp)
        self.tcp = self.lab.add("attack.pcap", lambda p: craft(p, "--parent", "tcp:port=21",
                                                                "--payload", "55 53 45 52 20 61 0d 0a",
                                                                "--payload", "s:33 33 31 0d 0a"))
        self.udp = self.lab.add("dns.pcap", lambda p: craft(p, "--parent", "udp:dport=53",
                                                             "--payload", "00 01 01 00 00 01 00 00 00 00 00 00"))

    def run_main(self, *args):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return cp.main(["--lab", self.lab.dir, *args])

    def test_checksum_bad_rewrites_only_the_l4_checksum(self):
        self.assertEqual(self.run_main("--profile", "checksum-bad"), 0)
        for name in ("attack.pcap", "dns.pcap"):
            with self.subTest(trace=name):
                lt, src = cp.read_pcap(os.path.join(self.lab.out, name))
                lt2, dst = cp.read_pcap(self.lab.profiled("checksum-bad", name))
                self.assertEqual(lt, lt2)
                self.assertEqual(len(src), len(dst))
                for (ts, a, orig), (ts2, b, orig2) in zip(src, dst):
                    self.assertTrue(l4_valid(a), "the crafted source has right checksums")
                    self.assertFalse(l4_valid(b), "every TCP/UDP checksum is wrong in the profile")
                    self.assertEqual((ts, orig, len(a)), (ts2, orig2, len(b)))
                    off = 14 + 20 + (16 if name == "attack.pcap" else 6)
                    self.assertEqual(a[:off] + a[off + 2:], b[:off] + b[off + 2:], "only the checksum field changes")
                    self.assertNotEqual(b[off:off + 2], b"\0\0", "a UDP 0 would mean no checksum, not a bad one")
        rec = load(self.lab.profiled("checksum-bad", "attack.profile.json"))
        self.assertEqual(rec["source"]["sha256"], sha(self.tcp))
        self.assertEqual(rec["changed"], {"tcp": 10})
        self.assertEqual(rec["sha256"], sha(self.lab.profiled("checksum-bad", "attack.pcap")))

    def test_checksum_bad_ipv6_udp(self):
        self.lab.add("v6.pcap", ipv6_udp_pcap)
        self.assertEqual(self.run_main("--profile", "checksum-bad", "--trace", "v6.pcap"), 0)
        _, src = cp.read_pcap(os.path.join(self.lab.out, "v6.pcap"))
        _, dst = cp.read_pcap(self.lab.profiled("checksum-bad", "v6.pcap"))
        self.assertTrue(l4_valid(src[0][1]))
        self.assertFalse(l4_valid(dst[0][1]))

    def test_bad_value_is_never_equivalent_to_the_right_one(self):
        frame = cp.read_pcap(self.udp)[1][0][1]
        for right in (0xDEAD, 0xBEEF, 0x0000, 0xFFFF):
            with self.subTest(right=hex(right)):
                orig = cp.l4_checksum
                cp.l4_checksum = lambda *a, r=right: r
                try:
                    out, which = cp.bad_checksum(1, frame, len(frame))
                finally:
                    cp.l4_checksum = orig
                got = struct.unpack("!H", out[40:42])[0]
                self.assertEqual(which, "udp")
                self.assertNotIn(got, {right, 0, 0xFFFF})

    def test_pcapng_blocks_hold_the_same_frames(self):
        self.assertEqual(self.run_main("--profile", "pcapng", "--trace", "attack.pcap"), 0)
        path = self.lab.profiled("pcapng", "attack.pcapng")
        blocks = pcapng_blocks(path)
        self.assertEqual(blocks[0][0], 0x0A0D0D0A)
        self.assertEqual(struct.unpack("<I", blocks[0][1][:4])[0], 0x1A2B3C4D)
        self.assertEqual(blocks[1][0], 1)
        self.assertEqual(struct.unpack("<HHI", blocks[1][1][:8]), (1, 0, 65535))
        epbs = [b for t, b in blocks if t == 6]
        _, src = cp.read_pcap(self.tcp)
        self.assertEqual(len(epbs), len(src))
        for body, (ts, data, orig) in zip(epbs, src):
            iface, hi, lo, cap, olen = struct.unpack("<IIIII", body[:20])
            self.assertEqual((iface, (hi << 32 | lo) * 1000, cap, olen), (0, ts, len(data), orig))
            self.assertEqual(body[20:20 + cap], data)
        self.assertEqual(load(self.lab.profiled("pcapng", "attack.profile.json"))["format"], "pcapng")

    def test_snaplen_cuts_frames_and_keeps_the_original_length(self):
        self.assertEqual(self.run_main("--profile", "snaplen-40", "--trace", "attack.pcap"), 0)
        path = self.lab.profiled("snaplen-40", "attack.pcap")
        with open(path, "rb") as f:
            self.assertEqual(struct.unpack("<IHHiIII", f.read(24))[5], 40)
        _, src = cp.read_pcap(self.tcp)
        _, dst = cp.read_pcap(path)
        for (_, a, orig), (_, b, orig2) in zip(src, dst):
            self.assertEqual(b, a[:40])
            self.assertEqual(orig2, orig)

    def test_ts_ns_writes_nanosecond_pcap_and_pcapng(self):
        self.assertEqual(self.run_main("--profile", "ts-ns", "--profile", "pcapng+ts-ns", "--trace", "attack.pcap"), 0)
        with open(self.lab.profiled("ts-ns", "attack.pcap"), "rb") as f:
            self.assertEqual(struct.unpack("<I", f.read(4))[0], cp.MAGIC_NS)
        self.assertEqual(cp.read_pcap(self.lab.profiled("ts-ns", "attack.pcap"))[1], cp.read_pcap(self.tcp)[1])
        blocks = pcapng_blocks(self.lab.profiled("pcapng+ts-ns", "attack.pcapng"))
        self.assertIn(struct.pack("<HH", 9, 1) + b"\x09", blocks[1][1], "IDB carries if_tsresol 9")
        lo = struct.unpack("<II", [b for t, b in blocks if t == 6][1][4:12])
        self.assertEqual((lo[0] << 32) | lo[1], cp.read_pcap(self.tcp)[1][1][0])

    def test_rule_test_set_emits_checksum_and_pcapng(self):
        self.assertEqual(self.run_main("--set", "rule-test"), 0)
        for path in ("checksum-bad/attack.pcap", "checksum-bad/dns.pcap", "pcapng/attack.pcapng", "pcapng/dns.pcapng"):
            self.assertTrue(os.path.isfile(os.path.join(self.lab.out, "profiles", path)), path)
        self.assertEqual(cp.SETS["rule-test"], ["checksum-bad", "pcapng"])

    def test_same_input_same_bytes(self):
        self.assertEqual(self.run_main("--profile", "checksum-bad+snaplen-50+pcapng"), 0)
        first = sha(self.lab.profiled("checksum-bad+snaplen-50+pcapng", "attack.pcapng"))
        self.assertEqual(self.run_main("--profile", "checksum-bad+snaplen-50+pcapng"), 0)
        self.assertEqual(sha(self.lab.profiled("checksum-bad+snaplen-50+pcapng", "attack.pcapng")), first)

    def test_frames_cut_by_the_capture_keep_their_checksum(self):
        self.lab.add("cut.pcap", lambda p: self.cut_first(p, 40))
        self.assertEqual(self.run_main("--profile", "checksum-bad", "--trace", "cut.pcap"), 0)
        src = cp.read_pcap(os.path.join(self.lab.out, "cut.pcap"))[1]
        dst = cp.read_pcap(self.lab.profiled("checksum-bad", "cut.pcap"))[1]
        self.assertEqual(dst[0], src[0], "a frame the capture cut has no checksum to rewrite")
        self.assertEqual(load(self.lab.profiled("checksum-bad", "cut.profile.json"))["changed"], {"tcp": 9})

    def test_checksum_bad_with_snaplen(self):
        self.assertEqual(self.run_main("--profile", "checksum-bad+snaplen-50+pcapng", "--trace", "attack.pcap"), 0)
        rec = load(self.lab.profiled("checksum-bad+snaplen-50+pcapng", "attack.profile.json"))
        self.assertEqual(rec["changed"], {"tcp": 10, "truncated": 10})
        self.assertEqual(rec["checkable_bad_checksums"], 0)

    def test_checksum_bad_needs_a_whole_segment(self):
        self.lab.add("allcut.pcap", lambda p: self.cut_first(p, 40, every=True))
        self.assertEqual(self.run_main("--profile", "checksum-bad", "--trace", "allcut.pcap"), 2)

    def test_checksum_bad_skips_a_trace_with_no_tcp_or_udp(self):
        """An ARP-only trace (an nmap -sn sweep) has nothing to rewrite: SKIP, not FAIL (issue #80)."""
        arp = (b"\xff" * 6 + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x06" + b"\x00\x01\x08\x00\x06\x04\x00\x01"
               + b"\x02\x00\x00\x00\x00\x01" + bytes([198, 51, 100, 2]) + b"\x00" * 6 + bytes([198, 51, 100, 3]))
        ts = cp.read_pcap(self.tcp)[1][0][0]
        self.lab.add("arp.pcap", lambda p: cp.write_pcap(p, cp.LINKTYPE_ETHERNET, [(ts, arp, len(arp))] * 3, 65535, False))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cp.main(["--lab", self.lab.dir, "--set", "rule-test", "--trace", "arp.pcap"])
        self.assertEqual(rc, 0, out.getvalue())
        self.assertIn("SKIP checksum-bad arp.pcap: no TCP/UDP to rewrite", out.getvalue())
        self.assertIn("1 skipped: profile not applicable", out.getvalue())
        self.assertFalse(os.path.exists(os.path.join(self.lab.dir, "out", "profiles", "checksum-bad", "arp.pcap")))
        self.assertTrue(os.path.exists(os.path.join(self.lab.dir, "out", "profiles", "pcapng", "arp.pcapng")))

    def cut_first(self, path, n, every=False):
        lt, frames = cp.read_pcap(self.tcp)
        cut = [(ts, d[:n] if every or i == 0 else d, o) for i, (ts, d, o) in enumerate(frames)]
        cp.write_pcap(path, lt, cut, 65535, False)

    def test_refuses_an_unverified_trace(self):
        self.lab.add("bad.pcap", lambda p: shutil.copy(self.tcp, p), ok=False)
        self.assertEqual(self.run_main("--profile", "pcapng", "--trace", "bad.pcap"), 2)
        self.assertFalse(os.path.exists(self.lab.profiled("pcapng", "bad.pcapng")))

    def test_refuses_a_trace_changed_after_its_provenance(self):
        with open(self.tcp, "ab") as f:
            f.write(struct.pack("<IIII", 1, 0, 0, 0))
        self.assertEqual(self.run_main("--profile", "pcapng", "--trace", "attack.pcap"), 2)

    def test_bad_profile_names(self):
        for spec in ("", "nope", "snaplen-0", "snaplen-x", "snaplen-262145", "snaplen-010", "pcapng+pcapng",
                     "snaplen-10+snaplen-20", "pcapng+"):
            with self.subTest(spec=spec):
                with self.assertRaises(cp.ProfileError):
                    cp.parse_profile(spec)
        self.assertEqual(cp.parse_profile("snaplen-200")["snaplen"], 200)
        self.assertEqual(self.run_main("--profile", "nope"), 1)
        self.assertEqual(self.run_main("--profile", "pcapng", "--trace", "../x.pcap"), 1)

    def test_rejects_pcapng_input(self):
        self.assertEqual(self.run_main("--profile", "pcapng", "--trace", "attack.pcap"), 0)
        with self.assertRaises(cp.ProfileError):
            cp.read_pcap(self.lab.profiled("pcapng", "attack.pcapng"))


class CaptureProfileDocs(unittest.TestCase):
    """The per-engine reference names every profile, the set and each engine's flag."""

    def test_reference_covers_profiles_and_engines(self):
        with open(os.path.join(REFS, "capture-profiles.md")) as f:
            text = f.read()
        for name in [p for p in cp.PROFILES] + ["rule-test", "snaplen-200"]:
            self.assertTrue(name in text, name)
        for flag in ("-k none", "Snort 2", "Snort 3", "Suricata", "Zeek", "-C", "test_rule.sh",
                     "post-hoc", "CIC-IDS2018"):
            self.assertTrue(flag in text, flag)

    def test_skill_and_cli_name_the_command(self):
        with open(os.path.join(SCRIPTS, "..", "SKILL.md")) as f:
            self.assertTrue("cyberlab profile" in f.read(), "SKILL.md names cyberlab profile")
        with open(os.path.join(SCRIPTS, "cyberlab")) as f:
            self.assertTrue("profile <lab>" in f.read(), "the CLI usage names profile")


if __name__ == "__main__":
    unittest.main()
