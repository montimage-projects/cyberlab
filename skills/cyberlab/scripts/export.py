#!/usr/bin/env python3
"""Export a lab's verified traces to a shared folder. Runs INSIDE the tools image (`cyberlab export`).

Usage: export.py --lab <dir> --dest <dir> [--trace <name.pcap>]...   (default: every expect.json trace in out/)

For each trace it copies <trace>.pcap, <stem>.provenance.json and <stem>.md, writes <stem>.verify.json
(that trace's entry of out/verify.json) and merges the entry into <dest>/verify.json, which the
security-rule-generator skills' test_rule.sh reads next to the pcap. Each capture profile already
derived from that exact trace (out/profiles/<profile>/<stem>.profile.json whose source sha256 matches)
is copied to <dest>/profiles/<profile>/ with its record, the layout test_rule.sh --profiles expects.
A trace is refused when its provenance does not describe the file, when verify.json has no entry for
it, a stale one (another sha256) or a failed check, or when <dest>/verify.json already holds another
trace under the same name (export each lab to its own folder). Exit 0 when every trace was exported,
2 when one was refused, 1 on a usage error.
"""
import argparse
import hashlib
import json
import os
import shutil
import sys


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_json(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=1)
        f.write("\n")
    os.replace(tmp, path)


def export_trace(lab, dest, trace, merged):
    """Copy one trace with its sidecars; return (ok, message)."""
    out = os.path.join(lab, "out")
    stem = trace[:-5]
    src = os.path.join(out, trace)
    if not os.path.isfile(src):
        return False, "not found in out/: generate it first (cyberlab run or craft)"
    digest = sha256(src)
    prov = load(os.path.join(out, stem + ".provenance.json"))
    if not isinstance(prov, dict) or prov.get("sha256") != digest:
        return False, "its provenance is missing or describes another file: regenerate it"
    entry = (load(os.path.join(out, "verify.json"), {}) or {}).get(trace)
    if not isinstance(entry, dict) or entry.get("sha256") != digest:
        return False, "out/verify.json has no current entry for it: run cyberlab verify <lab> " + trace
    checks = entry.get("checks") or []
    bad = [c for c in checks if not (isinstance(c, dict) and c.get("ok") is True)]
    if not checks or bad:
        return False, f"it failed {len(bad)} of {len(checks)} verify check(s): fix the lab first"
    held = merged.get(trace)
    if isinstance(held, dict) and held.get("sha256") != digest:
        return False, f"{os.path.basename(dest)}/verify.json already holds another {trace}: export this lab to its own folder"
    for name in (trace, stem + ".provenance.json", stem + ".md"):
        if os.path.isfile(os.path.join(out, name)):
            shutil.copy2(os.path.join(out, name), os.path.join(dest, name))
    write_json(os.path.join(dest, stem + ".verify.json"), {trace: entry})
    merged[trace] = entry
    profiles = []
    pdir = os.path.join(out, "profiles")
    for spec in sorted(os.listdir(pdir)) if os.path.isdir(pdir) else []:
        rec = load(os.path.join(pdir, spec, stem + ".profile.json"))
        if not isinstance(rec, dict) or (rec.get("source") or {}).get("sha256") != digest:
            continue
        derived = os.path.join(pdir, spec, str(rec.get("output", "")))
        if not os.path.isfile(derived) or sha256(derived) != rec.get("sha256"):
            continue
        os.makedirs(os.path.join(dest, "profiles", spec), exist_ok=True)
        shutil.copy2(derived, os.path.join(dest, "profiles", spec, os.path.basename(derived)))
        shutil.copy2(os.path.join(pdir, spec, stem + ".profile.json"), os.path.join(dest, "profiles", spec, stem + ".profile.json"))
        profiles.append(spec)
    extra = f", profiles {', '.join(profiles)}" if profiles else ""
    return True, f"sha256 {digest[:16]}, {len(checks)} verify check(s) ok{extra}"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--lab", required=True)
    ap.add_argument("--dest", required=True)
    ap.add_argument("--trace", action="append")
    a = ap.parse_args(argv)
    exp = load(os.path.join(a.lab, "expect.json"))
    if not isinstance(exp, dict) or not isinstance(exp.get("traces"), dict):
        print(f"Error: {a.lab}/expect.json is missing or has no traces", file=sys.stderr)
        return 1
    traces = a.trace or [t for t in exp["traces"] if os.path.isfile(os.path.join(a.lab, "out", t))]
    if not traces:
        print("Error: no trace to export: out/ holds none of the expect.json traces", file=sys.stderr)
        return 1
    for t in traces:
        if not t.endswith(".pcap") or os.path.basename(t) != t or t.startswith("."):
            print(f"Error: trace '{t}': name a trace in out/, e.g. attack.pcap", file=sys.stderr)
            return 1
    os.makedirs(a.dest, exist_ok=True)
    vpath = os.path.join(a.dest, "verify.json")
    merged = load(vpath, {})
    if not isinstance(merged, dict):
        print(f"Error: {vpath} is not a cyberlab verify.json", file=sys.stderr)
        return 1
    failed = 0
    for t in traces:
        ok, msg = export_trace(a.lab, a.dest, t, merged)
        print(f"{'PASS' if ok else 'FAIL'} export {t}: {msg}")
        failed += 0 if ok else 1
    write_json(vpath, merged)
    print(f"RESULT {'PASS' if failed == 0 else 'FAIL'} export ({len(traces) - failed} of {len(traces)} trace(s))")
    return 0 if failed == 0 else 2


if __name__ == "__main__":
    sys.exit(main())
