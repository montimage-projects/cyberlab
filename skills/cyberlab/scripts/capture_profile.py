#!/usr/bin/env python3
"""Derive a mission's traces under named capture profiles (cyberlab profile).

Benchmark captures differ from lab captures in ways that change what an
engine does with them: a capture taken on a host with checksum offload holds
TCP/UDP checksums the NIC never filled in, a dataset may ship as pcapng, a
capture may cut every frame to a snap length, and a file may carry nanosecond
timestamps. A profile rewrites a verified lab trace the same way, so a rule
can be run under that condition before it is evaluated on the dataset.

    capture_profile.py --lab <lab> --profile checksum-bad [--trace attack.pcap]...
    capture_profile.py --lab <lab> --set rule-test           # checksum-bad, then pcapng
    capture_profile.py --list

Profiles (join several with '+', e.g. checksum-bad+pcapng):

- checksum-bad  every unfragmented TCP and UDP segment over IPv4 or IPv6 gets
                a wrong, non-zero checksum (what a capture of TX-offloaded
                traffic holds); IPv4 header checksums are kept.
- pcapng        write pcapng (SHB, IDB, one EPB per frame) instead of pcap.
- snaplen-N     cut every frame to N bytes (1..262144); the original length
                is kept, and the file's snap length is N.
- ts-ns         nanosecond timestamp resolution (pcap magic a1b23c4d, or
                if_tsresol 9 in pcapng). The values are the source's
                microseconds times 1000: the format changes, not the timing.

Input: a classic pcap (either byte order, micro- or nanosecond). Output:
<lab>/out/profiles/<profile>/<trace stem>.pcap or .pcapng, and
<trace stem>.profile.json beside it (source trace, its sha256 and verify
result, the profile, what changed, the output sha256). A trace is profiled
only when its provenance sha256 matches the file and every check in
out/verify.json passed for it. The same input gives the same bytes.

Only the Python standard library is used; tshark/capinfos, when present (the
tools image), cross-check the output. Exit: 0 written, 1 usage, 2 a check
failed.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys

PROFILES = {
    "checksum-bad": "TCP/UDP checksums wrong (TX checksum offload)",
    "pcapng": "pcapng file format",
    "snaplen-N": "frames cut to N bytes, original length kept",
    "ts-ns": "nanosecond timestamp resolution",
}
#: Named sets: one command emits every profile of the set, each in its own directory.
SETS = {"rule-test": ["checksum-bad", "pcapng"]}
#: Written in place of a TCP/UDP checksum; the other one when the right checksum equals it.
BAD_CHECKSUMS = (0xDEAD, 0xBEEF)
MAX_SNAPLEN = 262144
LINKTYPE_ETHERNET, LINKTYPE_RAW, LINKTYPE_IPV4, LINKTYPE_IPV6 = 1, 101, 228, 229
LINKTYPE_LINUX_SLL = 113
MAGIC_US, MAGIC_NS = 0xA1B2C3D4, 0xA1B23C4D


class ProfileError(Exception):
    """A bad profile, trace or input file: exit 1 (usage) or 2 (check)."""

    def __init__(self, msg, code=1):
        super().__init__(msg)
        self.code = code


# --------------------------------------------------------------------------- profile names


class ProfileSkip(Exception):
    """The profile does not apply to this trace (checksum-bad on a trace with no TCP/UDP): reported, not failed."""


def parse_profile(spec):
    """'checksum-bad+pcapng' -> {"checksum_bad": True, "pcapng": True, "snaplen": None, "ts_ns": False}."""
    opts = {"checksum_bad": False, "pcapng": False, "snaplen": None, "ts_ns": False}
    parts = spec.split("+") if spec else []
    if not parts or any(not p for p in parts):
        raise ProfileError(f"profile '{spec}': name one or more of {', '.join(PROFILES)} joined by '+'")
    if len(set(parts)) != len(parts):
        raise ProfileError(f"profile '{spec}' names a profile twice")
    for p in parts:
        if p == "checksum-bad":
            opts["checksum_bad"] = True
        elif p == "pcapng":
            opts["pcapng"] = True
        elif p == "ts-ns":
            opts["ts_ns"] = True
        elif p.startswith("snaplen-"):
            n = p[len("snaplen-"):]
            if opts["snaplen"] is not None:
                raise ProfileError(f"profile '{spec}' names two snap lengths")
            if not n.isdigit() or not 1 <= int(n) <= MAX_SNAPLEN or n != str(int(n)):
                raise ProfileError(f"profile '{p}': N must be a whole number from 1 to {MAX_SNAPLEN}, e.g. snaplen-200")
            opts["snaplen"] = int(n)
        else:
            raise ProfileError(f"unknown profile '{p}'. Profiles: {', '.join(PROFILES)}; sets: {', '.join(SETS)}")
    return opts


# --------------------------------------------------------------------------- pcap in


def read_pcap(path):
    """(linktype, [(ts_ns, data, orig_len)]) of a classic pcap file."""
    with open(path, "rb") as f:
        raw = f.read()
    if len(raw) < 24:
        raise ProfileError(f"{path}: not a pcap file (too short)", 2)
    magic_le = struct.unpack("<I", raw[:4])[0]
    magic_be = struct.unpack(">I", raw[:4])[0]
    if magic_le in (MAGIC_US, MAGIC_NS):
        e, magic = "<", magic_le
    elif magic_be in (MAGIC_US, MAGIC_NS):
        e, magic = ">", magic_be
    elif raw[:4] == b"\x0a\x0d\x0d\x0a":
        raise ProfileError(f"{path}: is pcapng; profiles start from the classic pcap a lab writes", 2)
    else:
        raise ProfileError(f"{path}: not a pcap file (magic {raw[:4].hex()})", 2)
    linktype = struct.unpack(e + "I", raw[20:24])[0] & 0x0FFFFFFF
    scale = 1000 if magic == MAGIC_US else 1
    frames, off = [], 24
    while off < len(raw):
        if off + 16 > len(raw):
            raise ProfileError(f"{path}: truncated record header at byte {off}", 2)
        sec, frac, incl, orig = struct.unpack(e + "IIII", raw[off:off + 16])
        off += 16
        if off + incl > len(raw):
            raise ProfileError(f"{path}: truncated frame at byte {off}", 2)
        frames.append((sec * 1_000_000_000 + frac * scale, raw[off:off + incl], max(orig, incl)))
        off += incl
    return linktype, frames


# --------------------------------------------------------------------------- checksums


def ones_sum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s


def l4_checksum(pseudo, segment, csum_off):
    """The right checksum of a TCP/UDP segment, its checksum field read as 0."""
    seg = segment[:csum_off] + b"\0\0" + segment[csum_off + 2:]
    return (~ones_sum(pseudo + seg)) & 0xFFFF


def ip_offset(linktype, frame):
    """(offset of the IP header, IP version) in a frame, or (None, None)."""
    if linktype == LINKTYPE_ETHERNET:
        off, etype = 14, (struct.unpack("!H", frame[12:14])[0] if len(frame) >= 14 else 0)
        while etype in (0x8100, 0x88A8) and len(frame) >= off + 4:   # VLAN tags
            etype = struct.unpack("!H", frame[off + 2:off + 4])[0]
            off += 4
    elif linktype == LINKTYPE_LINUX_SLL:
        off, etype = 16, (struct.unpack("!H", frame[14:16])[0] if len(frame) >= 16 else 0)
    elif linktype in (LINKTYPE_RAW, LINKTYPE_IPV4, LINKTYPE_IPV6):
        off = 0
        etype = {4: 0x0800, 6: 0x86DD}.get(frame[0] >> 4 if frame else 0, 0)
    else:
        return None, None
    return off, {0x0800: 4, 0x86DD: 6}.get(etype)


def bad_checksum(linktype, frame, orig_len):
    """(frame with a wrong TCP/UDP checksum, "tcp"|"udp"), or (frame, None) when it has no whole,
    unfragmented TCP/UDP segment over IPv4/IPv6 to rewrite."""
    if len(frame) < orig_len:
        return frame, None   # cut by the capture: the checksum cannot be computed
    off, ver = ip_offset(linktype, frame)
    if ver == 4 and len(frame) >= off + 20:
        ihl = (frame[off] & 0x0F) * 4
        total = struct.unpack("!H", frame[off + 2:off + 4])[0]
        flags_frag = struct.unpack("!H", frame[off + 6:off + 8])[0]
        proto = frame[off + 9]
        if ihl < 20 or flags_frag & 0x3FFF or off + total > len(frame) or total < ihl:
            return frame, None   # fragment, or a header that does not fit
        l4 = off + ihl
        seg = frame[l4:off + total]
        pseudo = frame[off + 12:off + 20] + struct.pack("!BBH", 0, proto, len(seg))
    elif ver == 6 and len(frame) >= off + 40:
        proto = frame[off + 6]   # extension headers (fragments among them) are left alone
        plen = struct.unpack("!H", frame[off + 4:off + 6])[0]
        l4 = off + 40
        if l4 + plen > len(frame):
            return frame, None
        seg = frame[l4:l4 + plen]
        pseudo = frame[off + 8:off + 40] + struct.pack("!IxxxB", len(seg), proto)
    else:
        return frame, None
    if proto == 6 and len(seg) >= 20:
        name, coff = "tcp", 16
    elif proto == 17 and len(seg) >= 8:
        name, coff = "udp", 6
    else:
        return frame, None
    right = l4_checksum(pseudo, seg, coff)
    # 0x0000 and 0xFFFF are the same number in ones' complement, and a UDP 0 means "no checksum"
    equal = {right, (~right) & 0xFFFF if right in (0, 0xFFFF) else right}
    bad = BAD_CHECKSUMS[0] if BAD_CHECKSUMS[0] not in equal else BAD_CHECKSUMS[1]
    at = l4 + coff
    return frame[:at] + struct.pack("!H", bad) + frame[at + 2:], name


def carries_l4(linktype, frame):
    """True when the frame is IPv4/IPv6 carrying TCP or UDP (whole or cut)."""
    off, ver = ip_offset(linktype, frame)
    if ver == 4 and len(frame) >= off + 10:
        return frame[off + 9] in (6, 17)
    if ver == 6 and len(frame) >= off + 7:
        return frame[off + 6] in (6, 17)
    return False


# --------------------------------------------------------------------------- write


def pad4(b):
    return b + b"\0" * (-len(b) % 4)


def write_pcap(path, linktype, frames, snaplen, ts_ns):
    out = [struct.pack("<IHHiIII", MAGIC_NS if ts_ns else MAGIC_US, 2, 4, 0, 0, snaplen, linktype)]
    for ts, data, orig in frames:
        sec, ns = divmod(ts, 1_000_000_000)
        out.append(struct.pack("<IIII", sec, ns if ts_ns else ns // 1000, len(data), orig) + data)
    write_bytes(path, b"".join(out))


def write_pcapng(path, linktype, frames, snaplen, ts_ns):
    def block(btype, body):
        body = pad4(body)
        n = 12 + len(body)
        return struct.pack("<II", btype, n) + body + struct.pack("<I", n)

    shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1) + struct.pack("<HH", 0, 0))
    opts = b""
    if ts_ns:   # if_tsresol 9 (10^-9 s); the default, absent, is microseconds
        opts += struct.pack("<HH", 9, 1) + pad4(bytes([9]))
    opts += struct.pack("<HH", 0, 0) if opts else b""
    idb = block(0x00000001, struct.pack("<HHI", linktype, 0, snaplen) + opts)
    out = [shb, idb]
    for ts, data, orig in frames:
        units = ts if ts_ns else ts // 1000
        out.append(block(0x00000006, struct.pack("<IIIII", 0, units >> 32, units & 0xFFFFFFFF, len(data), orig) + data))
    write_bytes(path, b"".join(out))


def write_bytes(path, data):
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------- apply


def apply_profile(src, dst_dir, stem, spec):
    """Write the profiled trace; return its record (without the source's verify/provenance facts)."""
    opts = parse_profile(spec)
    linktype, frames = read_pcap(src)
    if not frames:
        raise ProfileError(f"{src}: no frames", 2)
    if opts["checksum_bad"] and ip_offset(linktype, b"\0" * 64)[0] is None:
        raise ProfileError(f"{src}: checksum-bad supports Ethernet, Linux cooked and raw IP link types (got {linktype})", 2)
    changed = {"tcp": 0, "udp": 0, "truncated": 0}
    out, whole_bad = [], 0   # whole_bad: rewritten frames left whole, whose checksum a reader can still check
    for ts, data, orig in frames:
        which = None
        if opts["checksum_bad"]:
            data, which = bad_checksum(linktype, data, orig)
            if which:
                changed[which] += 1
        if opts["snaplen"] is not None and len(data) > opts["snaplen"]:
            data = data[:opts["snaplen"]]
            changed["truncated"] += 1
        elif which:
            whole_bad += 1
        out.append((ts, data, orig))
    if opts["checksum_bad"] and not (changed["tcp"] or changed["udp"]):
        if any(carries_l4(linktype, data) for _ts, data, _orig in frames):
            raise ProfileError(f"{src}: checksum-bad found no whole TCP or UDP segment to rewrite", 2)
        # an ARP-only or ICMP-only trace (e.g. an nmap -sn sweep) has nothing this profile changes
        raise ProfileSkip(f"no TCP/UDP to rewrite: {os.path.basename(src)} holds no whole TCP or UDP segment")
    snaplen = opts["snaplen"] or 65535
    snaplen = max(snaplen, max(len(d) for _, d, _ in out))
    os.makedirs(dst_dir, exist_ok=True)
    ext = ".pcapng" if opts["pcapng"] else ".pcap"
    dst = os.path.join(dst_dir, stem + ext)
    (write_pcapng if opts["pcapng"] else write_pcap)(dst, linktype, out, snaplen, opts["ts_ns"])
    return {"profile": spec, "output": os.path.basename(dst), "format": "pcapng" if opts["pcapng"] else "pcap",
            "linktype": linktype, "snaplen": snaplen, "timestamp_resolution": "ns" if opts["ts_ns"] else "us",
            "frames": len(out), "changed": {k: v for k, v in changed.items() if v},
            "sha256": sha256(dst), "checkable_bad_checksums": whole_bad}, dst


def cross_check(dst, rec):
    """Read the output back with the capture tools when they are installed; (ok, notes)."""
    notes, ok = [], True
    if shutil.which("capinfos"):
        p = subprocess.run(["capinfos", "-c", "-M", "-t", dst], capture_output=True, text=True)
        n = next((l.split(":", 1)[1].strip() for l in p.stdout.splitlines() if l.startswith("Number of packets")), "")
        ft = next((l.split(":", 1)[1].strip() for l in p.stdout.splitlines() if l.startswith("File type")), "")
        good = p.returncode == 0 and n == str(rec["frames"])
        ok = ok and good
        notes.append(f"{'PASS' if good else 'FAIL'} capinfos reads {n or '?'} frames ({ft or p.stderr.strip()[:80]})")
    want = rec["checkable_bad_checksums"]
    if shutil.which("tshark") and want:
        p = subprocess.run(["tshark", "-n", "-r", dst, "-o", "tcp.check_checksum:TRUE", "-o", "udp.check_checksum:TRUE",
                            "-Y", "tcp.checksum.status == 0 || udp.checksum.status == 0", "-T", "fields", "-e", "frame.number"],
                           capture_output=True, text=True)
        bad = len([l for l in p.stdout.splitlines() if l.strip()])
        good = p.returncode == 0 and bad == want
        ok = ok and good
        notes.append(f"{'PASS' if good else 'FAIL'} tshark flags {bad} bad TCP/UDP checksum(s), expected {want}")
    return ok, notes


def source_facts(lab, trace):
    """The source trace's sha256 and verify result; ProfileError when it is not a verified, unchanged trace."""
    out = os.path.join(lab, "out")
    path = os.path.join(out, trace)
    if not os.path.isfile(path):
        raise ProfileError(f"out/{trace} not found: generate it first (cyberlab run or craft)", 2)
    digest = sha256(path)
    try:
        with open(os.path.join(out, trace[:-5] + ".provenance.json")) as f:
            prov = json.load(f)
    except (OSError, ValueError):
        raise ProfileError(f"out/{trace} has no readable provenance: regenerate it with cyberlab run or craft", 2)
    if prov.get("sha256") != digest:
        raise ProfileError(f"out/{trace} differs from the file its provenance describes: regenerate it", 2)
    try:
        with open(os.path.join(out, "verify.json")) as f:
            checks = (json.load(f).get(trace) or {}).get("checks") or []
    except (OSError, ValueError, AttributeError):
        checks = []
    if not checks or not all(c.get("ok") for c in checks):
        raise ProfileError(f"out/{trace} has not passed its expectations (out/verify.json): run cyberlab verify first", 2)
    return {"trace": trace, "sha256": digest, "origin": prov.get("origin", ""), "frames": prov.get("frames"),
            "verify": f"PASS ({len(checks)} checks)"}


def default_traces(lab):
    try:
        with open(os.path.join(lab, "expect.json")) as f:
            names = list(json.load(f).get("traces", {}))
    except (OSError, ValueError, AttributeError):
        raise ProfileError("no readable expect.json in the lab")
    return [n for n in names if n.endswith(".pcap") and os.path.isfile(os.path.join(lab, "out", n))]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--lab", help="lab directory holding expect.json and out/")
    ap.add_argument("--profile", action="append", default=[], help="profile, e.g. checksum-bad or snaplen-200+pcapng (repeatable)")
    ap.add_argument("--set", action="append", default=[], choices=sorted(SETS), help="a named set of profiles")
    ap.add_argument("--trace", action="append", help="profile only this trace (default: every expect.json trace in out/)")
    ap.add_argument("--version", default="", help="cyberlab version, recorded in each .profile.json")
    ap.add_argument("--command", default="", help="the command line, recorded in each .profile.json")
    ap.add_argument("--list", action="store_true", help="list the profiles and sets")
    a = ap.parse_args(argv)
    if a.list:
        for name, what in PROFILES.items():
            print(f"{name:14s} {what}")
        for name, members in SETS.items():
            print(f"{'--set ' + name:14s} {', '.join(members)}")
        return 0
    try:
        specs = list(a.profile)
        for s in a.set:
            specs += [p for p in SETS[s] if p not in specs]
        if not a.lab or not specs:
            raise ProfileError("give --lab and at least one --profile or --set (--list shows them)")
        for s in specs:
            parse_profile(s)
        traces = a.trace or default_traces(a.lab)
        if not traces:
            raise ProfileError("no trace to profile: out/ holds none of the expect.json traces yet", 2)
        for t in traces:
            if not t.endswith(".pcap") or os.path.basename(t) != t or t.startswith("."):
                raise ProfileError(f"trace '{t}': name a trace in out/, e.g. attack.pcap")
        sources = {t: source_facts(a.lab, t) for t in traces}
    except ProfileError as e:
        print(f"Error: {e}", file=sys.stderr)
        return e.code
    failed = skipped = 0
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for spec in specs:
        dst_dir = os.path.join(a.lab, "out", "profiles", spec)
        for t in traces:
            try:
                rec, dst = apply_profile(os.path.join(a.lab, "out", t), dst_dir, t[:-5], spec)
            except ProfileSkip as e:
                print(f"SKIP {spec} {t}: {e}")
                skipped += 1
                continue
            except ProfileError as e:
                print(f"FAIL {spec} {t}: {e}")
                failed += 1
                continue
            ok, notes = cross_check(dst, rec)
            rel = os.path.relpath(dst, a.lab)
            record = {"source": sources[t], **rec, "checks": notes, "created_at": now,
                      "cyberlab_version": a.version, "command": a.command}
            write_bytes(os.path.join(dst_dir, t[:-5] + ".profile.json"),
                        (json.dumps(record, indent=1) + "\n").encode())
            what = ", ".join(f"{v} {k}" for k, v in rec["changed"].items()) or "format only"
            print(f"{'PASS' if ok else 'FAIL'} {spec} {rel}: {rec['frames']} frames, {what}")
            for n in notes:
                print(f"  {n}")
            failed += 0 if ok else 1
    print(f"RESULT {'PASS' if failed == 0 else 'FAIL'} capture profiles ({failed} failed"
          + (f", {skipped} skipped: profile not applicable" if skipped else "") + ")")
    return 0 if failed == 0 else 2


if __name__ == "__main__":
    sys.exit(main())
