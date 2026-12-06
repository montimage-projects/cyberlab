#!/usr/bin/env python3
"""Give a new lab a free TEST-NET subnet. Runs INSIDE the tools image (`cyberlab new`).

Usage: subnet.py --lab <dir> [--labs-root <dir>] [--want auto|<cidr>] [--used <cidr>]...

A template pins one subnet (the compose file's single ipam subnet). Labs started in parallel from the
same template, or from templates that share a range, would collide, so `new` moves the copy to the
first block of the same size inside the RFC 5737 ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
that overlaps no Docker network (--used, from `docker network inspect`) and no other lab under
--labs-root (each <labs-root>/*/docker-compose.yml). The template's own subnet is kept when it is free.
Moving rewrites every IPv4 address of the old subnet, host offset kept, in every text file of the lab
(compose, expect.json, configs, zone files, scripts, mission.md, mechanism.md): out/ is left alone.
A lab with several subnets is left as it is (NOTE): its addresses are tied together.
Prints one PASS or NOTE line; exit 0, or 1 on a bad --want.
"""
import argparse
import glob
import ipaddress
import os
import re
import sys

TEST_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
SUBNET_RE = re.compile(r"subnet:\s*\"?([0-9]{1,3}(?:\.[0-9]{1,3}){3}/[0-9]{1,2})")
ADDR_RE = re.compile(r"(?<![0-9.])([0-9]{1,3}(?:\.[0-9]{1,3}){3})(?![0-9]|\.[0-9])")


def compose_subnets(path):
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except OSError:
        return []
    nets = []
    for s in SUBNET_RE.findall(text):
        try:
            nets.append(ipaddress.ip_network(s, strict=False))
        except ValueError:
            pass
    return nets


def candidates(prefix):
    for big in TEST_NETS:
        if prefix >= big.prefixlen:
            yield from big.subnets(new_prefix=prefix)


def choose(current, used, want="auto"):
    """The subnet the lab should use: want if free, else current if free, else the first free block."""
    def free(n):
        return not any(n.overlaps(u) for u in used)
    if want != "auto":
        n = ipaddress.ip_network(want, strict=True)
        if n.prefixlen != current.prefixlen or not any(n.subnet_of(t) for t in TEST_NETS):
            raise ValueError(f"--subnet {want}: use a /{current.prefixlen} inside 192.0.2.0/24, 198.51.100.0/24 or 203.0.113.0/24")
        return n
    if free(current):
        return current
    for n in candidates(current.prefixlen):
        if free(n):
            return n
    return None


def remap(text, old, new):
    def sub(m):
        try:
            a = ipaddress.ip_address(m.group(1))
        except ValueError:
            return m.group(1)
        if a in old:
            return str(new.network_address + (int(a) - int(old.network_address)))
        return m.group(1)
    return ADDR_RE.sub(sub, text)


def rewrite(lab, old, new):
    changed = 0
    for root, dirs, files in os.walk(lab):
        if os.path.relpath(root, lab).split(os.sep)[0] == "out":
            dirs[:] = []
            continue
        for name in files:
            path = os.path.join(root, name)
            try:
                if os.path.getsize(path) > 2_000_000:
                    continue
                with open(path, "rb") as f:
                    raw = f.read()
                text = raw.decode("utf-8")
            except (OSError, UnicodeDecodeError):
                continue   # binary file: never edited
            new_text = remap(text, old, new)
            if new_text != text:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(new_text)
                changed += 1
    return changed


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--lab", required=True)
    ap.add_argument("--labs-root")
    ap.add_argument("--self-name", help="the lab's own directory name under --labs-root (skipped)")
    ap.add_argument("--want", default="auto")
    ap.add_argument("--used", action="append", default=[])
    a = ap.parse_args(argv)
    nets = compose_subnets(os.path.join(a.lab, "docker-compose.yml"))
    if len(nets) != 1:
        print(f"NOTE new subnet: the lab pins {len(nets)} subnets; kept as they are (run one such lab at a time)")
        return 0
    current = nets[0]
    used = []
    for u in a.used:
        try:
            used.append(ipaddress.ip_network(u, strict=False))
        except ValueError:
            pass
    if a.labs_root:
        me = os.path.realpath(a.lab)
        for compose in glob.glob(os.path.join(a.labs_root, "*", "docker-compose.yml")):
            d = os.path.dirname(compose)
            if os.path.realpath(d) != me and os.path.basename(d) != a.self_name:
                used.extend(compose_subnets(compose))
    try:
        new = choose(current, used, a.want)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    if new is None:
        print(f"NOTE new subnet: no free /{current.prefixlen} left in the TEST-NET ranges; kept {current}")
        return 0
    if new == current:
        print(f"NOTE new subnet {current} kept: no Docker network or sibling lab uses it")
        return 0
    n = rewrite(a.lab, current, new)
    print(f"PASS new subnet {current} -> {new} ({n} file(s) rewritten, host offsets kept)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
