#!/usr/bin/env python3
"""Check traces against a mission's expectations. Runs INSIDE the tools image (`cyberlab verify`).

Usage: verify.py --lab <dir> [--trace <name.pcap>]...     (default: every trace in expect.json)

<dir>/expect.json:
  {
    "max_frames": 10000,                       # optional, default 10000
    "traces": {
      "attack.pcap": [
        {"filter": "ftp.response.code == 530", "min": 5},
        {"filter": "ftp", "min": 1, "endpoints": 2}     # frames from >= 2 distinct sources
      ],
      "benign.pcap": [
        {"filter": "ftp", "min": 1},
        {"filter": "ftp.response.code == 530", "max": 0}
      ]
    }
  }

Each trace (in <dir>/out/) is first checked to be readable, Ethernet (or Linux cooked/raw IP),
non-empty and at most max_frames frames. Then each expectation counts the frames matching its
tshark display filter: PASS when min <= count <= max (min defaults to 1, or 0 when max is given; max to unbounded);
"endpoints": N also requires N distinct sources (ip.src, ipv6.src or eth.src) among them.
"count_field": F (with optional "count_value": V) counts occurrences of field F (equal to V) in the
matching frames instead of frames: use it when one packet carries several messages (HTTP/2,
SCTP chunks, pipelined requests), e.g. {"filter": "http2.type == 3", "count_field": "http2.type",
"count_value": "3", "min": 90}.
Rate, spread and spacing (what a time-window rule keys on). With window or distinct set, min and
max bound that measure, not the number of matching frames; the two cannot be combined in one
expectation (write two):
  "window": T      the most matches in any T-second window, e.g. {"filter": "dicom.pdu.type == 1",
                   "window": 5, "min": 21} (attack above a ">20 in 5 s" threshold) or "max": 20 (benign
                   below it); counts count_field occurrences when count_field is set.
  "distinct": F    the number of distinct values of field F among the matches, e.g.
                   {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0", "distinct": "tcp.dstport", "min": 1000}.
  "gap_min": S / "gap_max": S   every interval between consecutive matches is >= / <= S seconds
                   (needs 2 matches), e.g. one attempt every 20 s: "gap_min": 18, "gap_max": 22.
  "per": F         apply min/max per distinct value of field F (e.g. "tcp.stream"): the count of
                   every group must satisfy the range, so the smallest group count is checked
                   against min and the largest against max; counts count_field occurrences when
                   count_field is set. Use it for per-connection thresholds (renegotiations per
                   connection) where one group's count must not hide another's. It cannot be
                   combined with window or distinct in one expectation.
Relations between events (what a learn-then-detect or host-tagging rule keys on):
  "before_filter": F    count only matches before the first frame matching filter F.
  "after_filter": F     count only matches after the last frame matching filter F; with optional
                        "after_min": S / "after_max": S, count only matches at least / at most
                        S seconds after that reference frame (expiry windows).
  "same_source_as": F   count only matches sharing ip.src, ipv6.src or eth.src with a frame
                        matching filter F (the same host by IP or MAC).
"claim": text  the sentence of the brief this expectation proves (shown in the result).
Fields given to count_field and distinct must be dissected fields: tshark cannot print a byte slice
(tcp.payload[0:2]); check such values with one filter per value instead.
"relation": R narrows matches in Python for cross-type relations tshark rejects; currently supported: "tcp.seq_raw == ip.dst".
"ratio_filter": F (with optional "ratio_field": B, default frame.len) makes min/max bound the
                total bytes of B in matching frames divided by the total B in frames matching F,
                for reflection/amplification ratios. It is standalone: do not combine it with the
                other measures or relational selectors.
"after": F2 keeps only rows whose timestamp follows at least one row matching filter F2. Unlike
         "after_filter", it accepts any earlier reference frame rather than measuring from the last one
         and has no delay bounds; use it for simple failed-then-successful ordering.
Any other key fails the check (a misspelt "windows" would otherwise be ignored).
Relations between fields are plain tshark filters: "ftp.active.cip != ip.src" (a PORT naming another
host), "ip.src != 10.0.0.2" (a spoofed source).
Fidelity (reimplementation labs, issue #78): a lab whose generator reimplements a tool from its
source asserts each wire marker against the cited source, not against its own output:
  "reimplementation": {"tool": "owner/repo", "source": "<url at a commit>", "traces": ["attack.pcap"]}
  "fidelity": {"attack.pcap": [
     {"field": "tls.handshake.random", "filter": "tls.handshake.type == 2", "check": "not_all_zero",
      "source_url": "https://github.com/o/r/blob/<commit>/server.go", "source_lines": "59-60",
      "claim": "ServerHello random: rand.Read(ab)"}]}
  Every trace listed in reimplementation.traces needs at least one entry, and every entry needs
  field (except present/absent), check, source_url pinned to a commit (7-40 hex digits in the URL
  path or a ref= parameter, never a branch) and source_lines ("59-66" or "18-25,103"); otherwise
  verify fails. Checks, on the field's values in the frames matching filter (default: the field):
    equals E            every value equals E          length N / length_min N   every value's length
    matches_regex R     every value matches R         not_all_zero              no value is all zero
    not_constant_across_runs   the values are not all equal: across this trace and the traces named
                        in "runs" (first value of each), or across this trace's values when no runs
                        are given. A "random" field is checked for randomness this way, never for a value.
    present / absent    the filter matches at least one frame / no frame
  Value options: "occurrence": "first" (only the first value), "slice": [a, b] (bytes a..b of a byte
  field), "decode": "ascii" (byte field as latin-1 text), "extract": R (regex group 1 of the value),
  "unit": "bytes" (length of a byte field in bytes, not hex digits).
Prints PASS/FAIL lines, writes <dir>/out/verify.json, exits 0 when everything passed,
2 when a check failed, 1 on a usage or input error.
"""
import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys

KEYS = {"filter", "min", "max", "endpoints", "count_field", "count_value", "window", "distinct",
        "gap_min", "gap_max", "before_filter", "after_filter", "after_min", "after_max",
        "same_source_as", "claim", "relation", "after", "per", "ratio_filter", "ratio_field"}
RELATIONS = {"tcp.seq_raw == ip.dst"}
LINKTYPES_OK = ("ether", "linux cooked", "linux-sll", "raw ip", "rawip", "raw")


def die(msg):
    print(f"Error: {msg}", file=sys.stderr)
    sys.exit(1)


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p.returncode, p.stdout, p.stderr


def trace_info(path):
    rc, out, err = run(["capinfos", "-M", "-c", "-E", "-u", path])
    if rc != 0:
        return None, f"capinfos cannot read it: {err.strip()[:200]}"
    info = {}
    for line in out.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            info[k.strip()] = v.strip()
    rc, out, _ = run(["sha256sum", path])
    return {"frames": int(info.get("Number of packets", "0") or 0),
            "linktype": info.get("File encapsulation", "?"),
            "duration": info.get("Capture duration", "?"),
            "sha256": out.split()[0] if rc == 0 else "?"}, None


def matches(path, flt, field=None, value=None, distinct=None, relation=None):
    """Frames matching flt: one (time, units, distinct values, source) row each. units is 1, or with
    field the occurrences of field[=value] in the frame. relation narrows matches in Python for
    cross-type relations tshark rejects."""
    # tshark prints a field named twice only once, so ask for each name once and look columns up by name
    wanted = ["frame.time_relative", field, distinct,
              "tcp.seq_raw" if relation == "tcp.seq_raw == ip.dst" else None,
              "ip.dst" if relation == "tcp.seq_raw == ip.dst" else None,
              "ip.src", "ipv6.src", "eth.src"]
    names = list(dict.fromkeys(f for f in wanted if f))
    rc, out, err = run(["tshark", "-n", "-r", path, "-Y", flt, "-T", "fields", "-E", "separator=|"]
                       + [x for f in names for x in ("-e", f)])
    if rc != 0:
        return None, err.strip().splitlines()[0] if err.strip() else f"tshark exit {rc}"
    col = {f: i for i, f in enumerate(names)}
    rows = []
    for r in out.splitlines():
        if not r.strip():
            continue
        p = (r.split("|") + [""] * len(names))[:len(names)]
        units = 1
        if field:
            vals = [v for v in p[col[field]].split(",") if v != ""]
            units = sum(1 for v in vals if value is None or v == str(value))
        if relation == "tcp.seq_raw == ip.dst":
            seqs = [v for v in p[col["tcp.seq_raw"]].split(",") if v]
            dsts = [v for v in p[col["ip.dst"]].split(",") if v]
            try:
                if not any(int(seq) == int(ipaddress.ip_address(dst)) for seq in seqs for dst in dsts):
                    continue
            except (ValueError, TypeError):
                continue
        dvals = {v for v in p[col[distinct]].split(",") if v != ""} if distinct else set()
        srcvals = []
        for f in ("ip.src", "ipv6.src", "eth.src"):
            srcvals.extend(v for v in p[col[f]].split(",") if v)
        src = srcvals[0] if srcvals else ""
        rows.append((float(p[col["frame.time_relative"]] or 0), units, dvals, src, frozenset(srcvals)))
    return rows, None


def field_sum(path, flt, field):
    """(sum of numeric field values, matching frame count, error) for a display filter."""
    rc, out, err = run(["tshark", "-n", "-r", path, "-Y", flt, "-T", "fields", "-e", field])
    if rc != 0:
        return None, 0, err.strip().splitlines()[0] if err.strip() else f"tshark exit {rc}"
    total, frames = 0.0, 0
    for line in out.splitlines():
        if not line.strip():
            continue
        frames += 1
        for value in line.split(","):
            if not value:
                continue
            try:
                total += float(value)
            except ValueError:
                return None, frames, f"field {field} has non-numeric value {value!r}"
    return total, frames, None


def rows_following(rows, earlier_rows):
    """Rows whose timestamp follows at least one row from another filter."""
    return [row for row in rows if any(earlier[0] < row[0] for earlier in earlier_rows)]


def max_in_window(rows, width):
    """Most units in any window [t, t + width] that starts at a match."""
    best, j, acc = 0, 0, 0
    for i in range(len(rows)):
        while j < len(rows) and rows[j][0] - rows[i][0] <= width + 1e-9:
            acc += rows[j][1]
            j += 1
        best = max(best, acc)
        acc -= rows[i][1]
    return best


FIDELITY_KEYS = {"field", "filter", "check", "expected", "source_url", "source_lines", "claim", "runs",
                 "occurrence", "slice", "decode", "extract", "unit"}
FIDELITY_CHECKS = {"equals", "length", "length_min", "matches_regex", "not_all_zero",
                   "not_constant_across_runs", "present", "absent"}
PINNED_URL = re.compile(r"^https://\S*?(?:/(?:blob|raw|tree|commit|blame|archive)/[0-9a-f]{7,40}(?:[/.]|$)"
                        r"|raw\.githubusercontent\.com/[^/]+/[^/]+/[0-9a-f]{7,40}/"
                        r"|/\+/[0-9a-f]{7,40}/|[?&](?:ref|h|id|rev)=[0-9a-f]{7,40}(?:&|#|$))")
SOURCE_LINES = re.compile(r"^\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*$")
AGG = "\x1f"


def fidelity_problems(entry):
    """What makes a fidelity entry unusable: a missing or unpinned citation, an unknown check or key."""
    if not isinstance(entry, dict):
        return ["entry is not an object"]
    probs = []
    extra = sorted(set(entry) - FIDELITY_KEYS)
    if extra:
        probs.append(f"unknown key(s) {', '.join(extra)}")
    check = entry.get("check")
    if check not in FIDELITY_CHECKS:
        probs.append(f"check {check!r} is not one of {', '.join(sorted(FIDELITY_CHECKS))}")
    if check not in ("present", "absent") and not isinstance(entry.get("field"), str):
        probs.append("no field")
    if check in ("present", "absent") and not isinstance(entry.get("filter"), str):
        probs.append("present/absent need a filter")
    if check in ("equals", "length", "length_min", "matches_regex") and "expected" not in entry:
        probs.append(f"{check} needs expected")
    url = entry.get("source_url")
    if not isinstance(url, str) or not url:
        probs.append("no source_url: every claimed marker must cite the tool's source")
    elif not PINNED_URL.search(url):
        probs.append(f"source_url {url} is not pinned to a commit (a branch or tag can move)")
    lines = entry.get("source_lines")
    if not isinstance(lines, str) or not SOURCE_LINES.match(lines):
        probs.append("source_lines must name the cited lines, e.g. \"59-66\"")
    sl = entry.get("slice")
    if sl is not None and not (isinstance(sl, list) and len(sl) == 2 and all(isinstance(x, int) and x >= 0 for x in sl)
                               and sl[0] < sl[1]):
        probs.append("slice must be [start, end] byte offsets")
    if entry.get("decode") not in (None, "ascii"):
        probs.append("decode must be \"ascii\"")
    if entry.get("occurrence") not in (None, "first", "all"):
        probs.append("occurrence must be \"first\" or \"all\"")
    runs = entry.get("runs")
    if runs is not None and not (isinstance(runs, list) and all(isinstance(r, str) for r in runs)):
        probs.append("runs must list trace names")
    for key in ("extract", "expected"):
        if key == "expected" and check != "matches_regex":
            continue
        if isinstance(entry.get(key), str):
            try:
                re.compile(entry[key])
            except re.error as exc:
                probs.append(f"{key} is not a valid regex ({exc})")
    return probs


def is_hex_bytes(v):
    return bool(v) and re.fullmatch(r"[0-9a-fA-F]{2}(?::?[0-9a-fA-F]{2})*", v) is not None


def field_values(path, flt, field):
    """Every value of field in the frames matching flt, frame by frame, occurrence by occurrence."""
    rc, out, err = run(["tshark", "-n", "-r", path, "-Y", flt, "-T", "fields", "-E", "occurrence=a",
                        "-E", "aggregator=" + AGG, "-e", field])
    if rc != 0:
        return None, err.strip().splitlines()[0] if err.strip() else f"tshark exit {rc}"
    vals = []
    for line in out.splitlines():
        vals.extend(v for v in line.split(AGG) if v != "")
    return vals, None


def shape_values(vals, entry):
    """Apply occurrence, slice, decode and extract to raw tshark values."""
    if entry.get("occurrence") == "first":
        vals = vals[:1]
    out = []
    for v in vals:
        if (entry.get("slice") or entry.get("decode")) and is_hex_bytes(v):
            raw = bytes.fromhex(v.replace(":", ""))
            if entry.get("slice"):
                a, b = entry["slice"]
                raw = raw[a:b]
            v = raw.decode("latin-1") if entry.get("decode") == "ascii" else raw.hex()
        elif is_hex_bytes(v) and ":" in v:
            v = v.replace(":", "")
        if entry.get("extract"):
            m = re.search(entry["extract"], v, re.S)
            if not m:
                continue
            v = m.group(1) if m.groups() else m.group(0)
        out.append(v)
    return out


def all_zero(v):
    s = re.sub(r"\\x|[:\s]", "", v)
    return re.fullmatch(r"0*", s) is not None


def value_length(v, entry):
    return len(v) // 2 if entry.get("unit") == "bytes" and is_hex_bytes(v) else len(v)


def fidelity_verdict(entry, vals, run_vals=None):
    """(ok, detail) for one entry given its shaped values (and the first value of each run trace)."""
    check, exp = entry["check"], entry.get("expected")
    if check == "present":
        return bool(vals), f"{len(vals)} matching frame(s), expected at least 1"
    if check == "absent":
        return not vals, f"{len(vals)} matching frame(s), expected none"
    if not vals:
        return False, "no value found in the trace"
    shown = ", ".join(sorted(set(vals))[:3]) + (" ..." if len(set(vals)) > 3 else "")
    if check == "equals":
        bad = [v for v in vals if str(v).lower() != str(exp).lower()]
        return not bad, f"{len(vals)} value(s) ({shown}), expected all == {exp}"
    if check in ("length", "length_min"):
        lens = sorted({value_length(v, entry) for v in vals})
        ok = all((n == int(exp)) if check == "length" else (n >= int(exp)) for n in lens)
        return ok, f"length(s) {', '.join(map(str, lens))}, expected {'==' if check == 'length' else '>='} {exp}"
    if check == "matches_regex":
        bad = [v for v in vals if not re.search(exp, v)]
        return not bad, f"{len(vals)} value(s) ({shown}), {len(bad)} not matching /{exp}/"
    if check == "not_all_zero":
        zeros = sum(1 for v in vals if all_zero(v))
        return zeros == 0, f"{len(vals)} value(s), {zeros} all-zero"
    if check == "not_constant_across_runs":
        samples = vals[:1] + list(run_vals or []) if run_vals is not None else vals
        if len(samples) < 2:
            return False, "needs 2 samples (a second run in runs, or 2 values in this trace)"
        return len(set(samples)) > 1, f"{len(samples)} sample(s), {len(set(samples))} distinct"
    return False, f"unknown check {check}"


def check_fidelity(lab, name, path, entries, res):
    """Evaluate a trace's fidelity entries; each result goes through res(ok, text)."""
    for e in entries:
        probs = fidelity_problems(e)
        label = (e.get("field") or e.get("filter") or "?") if isinstance(e, dict) else "?"
        if probs:
            res(False, f"fidelity {label}: {'; '.join(probs)}")
            continue
        flt = e.get("filter") or e["field"]
        if e["check"] in ("present", "absent"):
            rows, err = matches(path, flt)
            vals = [] if rows is None else [1] * len(rows)
        else:
            raw, err = field_values(path, flt, e["field"])
            vals = None if raw is None else shape_values(raw, e)
        if err:
            res(False, f"fidelity {label}: tshark rejects '{flt}' or '{e.get('field')}': {err}")
            continue
        run_vals = None
        if e["check"] == "not_constant_across_runs" and e.get("runs"):
            run_vals = []
            for other in e["runs"]:
                opath = os.path.join(lab, "out", other)
                if not os.path.isfile(opath):
                    err = f"run trace {other} not found in out/"
                    break
                raw, err = field_values(opath, flt, e["field"])
                if err:
                    break
                run_vals.extend(shape_values(raw, e)[:1])
            if err:
                res(False, f"fidelity {label}: {err}")
                continue
        ok, detail = fidelity_verdict(e, vals, run_vals)
        what = f"fidelity {label} {e['check']}: {detail}; source {e['source_url']} lines {e['source_lines']}"
        if e.get("claim"):
            what += f" [claim: {e['claim']}]"
        res(ok, what)


def rows_before(rows, ref_rows):
    """Rows before the first reference frame; none when the reference is absent."""
    if not ref_rows:
        return []
    cutoff = min(r[0] for r in ref_rows)
    return [r for r in rows if r[0] < cutoff]


def rows_after(rows, ref_rows, min_delta=None, max_delta=None):
    """Rows after the last reference frame, optionally bounded by seconds since it."""
    if not ref_rows:
        return []
    base = max(r[0] for r in ref_rows)
    out = []
    for row in rows:
        delta = row[0] - base
        if delta <= 0:
            continue
        if min_delta is not None and delta < min_delta:
            continue
        if max_delta is not None and delta > max_delta:
            continue
        out.append(row)
    return out


def rows_same_source(rows, ref_rows):
    """Rows sharing any captured source identifier (IP, IPv6 or MAC) with a reference row."""
    refs = set().union(*(r[4] for r in ref_rows)) if ref_rows else set()
    return [r for r in rows if r[4] & refs]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--lab", required=True, help="lab directory holding expect.json and out/")
    ap.add_argument("--trace", action="append", help="check only this trace (repeatable)")
    a = ap.parse_args()
    exp_path = os.path.join(a.lab, "expect.json")
    if not os.path.isfile(exp_path):
        die(f"{exp_path} not found. Write the mission's expectations there (references/mission.md).")
    try:
        with open(exp_path) as f:
            exp = json.load(f)
    except json.JSONDecodeError as e:
        die(f"{exp_path} is not valid JSON ({e}).")
    traces = exp.get("traces")
    if not isinstance(traces, dict) or not traces:
        die(f"{exp_path} has no \"traces\" object. Example: {{\"traces\": {{\"capture.pcap\": [{{\"filter\": \"tcp.port == 6379\"}}]}}}}")
    max_frames = int(exp.get("max_frames", 10000))
    fidelity = exp.get("fidelity", {})
    reimpl = exp.get("reimplementation")
    if not isinstance(fidelity, dict):
        die(f"{exp_path}: \"fidelity\" must map trace names to lists of entries.")
    if reimpl is not None and not (isinstance(reimpl, dict) and isinstance(reimpl.get("traces", []), list)):
        die(f"{exp_path}: \"reimplementation\" must be an object with a \"traces\" list.")
    reimpl_traces = set((reimpl or {}).get("traces", []))
    stray = sorted((set(fidelity) | reimpl_traces) - set(traces))
    if stray:
        die(f"{exp_path}: fidelity or reimplementation names trace(s) with no expectations: {', '.join(stray)}.")
    names = a.trace or list(traces)
    unknown = [n for n in names if n not in traces]
    if unknown:
        die(f"no expectations for {', '.join(unknown)} in expect.json (it lists {', '.join(traces)}).")

    failed, report = 0, {}
    for name in names:
        path = os.path.join(a.lab, "out", name)
        rep = report[name] = {"checks": []}

        def res(ok, what):
            nonlocal failed
            failed += 0 if ok else 1
            rep["checks"].append({"ok": ok, "check": what})
            print(f"{'PASS' if ok else 'FAIL'} {name}: {what}")

        if not os.path.isfile(path):
            res(False, f"missing ({path}); generate it with `cyberlab run` or `cyberlab craft`")
            continue
        info, err = trace_info(path)
        if err:
            res(False, err)
            continue
        rep.update(info)
        res(info["linktype"].lower().startswith(LINKTYPES_OK), f"link type {info['linktype']} (Ethernet, Linux cooked or raw IP)")
        res(0 < info["frames"] <= max_frames, f"{info['frames']} frames (1..{max_frames})")
        exps = traces[name] if isinstance(traces[name], list) else []
        if not any(isinstance(e, dict) and e.get("filter") and int(e.get("min", 0 if "max" in e else 1)) >= 1 for e in exps):
            res(False, "no positive expectation (a filter with min >= 1): an empty or absent-only check proves nothing")
        for e in exps:
            flt = e.get("filter") if isinstance(e, dict) else None
            if not flt:
                res(False, f"expectation without a filter: {e}")
                continue
            unknown_keys = sorted(set(e) - KEYS)
            if unknown_keys:
                res(False, f"'{flt}': unknown key(s) {', '.join(unknown_keys)} (allowed: {', '.join(sorted(KEYS))})")
                continue
            if "window" in e and "distinct" in e:
                res(False, f"'{flt}': window and distinct measure different things; write two expectations")
                continue
            per = e.get("per")
            if per is not None and not isinstance(per, str):
                res(False, f"'{flt}': per must name a dissected field, e.g. \"tcp.stream\"")
                continue
            if per is not None and ("window" in e or "distinct" in e):
                res(False, f"'{flt}': per groups the count itself; it cannot combine with window or distinct")
                continue
            lo, hi, ep = int(e.get("min", 0 if "max" in e else 1)), e.get("max"), e.get("endpoints")
            cf, cv, win, dist = e.get("count_field"), e.get("count_value"), e.get("window"), e.get("distinct")
            gmin, gmax = e.get("gap_min"), e.get("gap_max")
            before_f, after_f, same_source = e.get("before_filter"), e.get("after_filter"), e.get("same_source_as")
            after_simple = e.get("after")
            amin, amax = e.get("after_min"), e.get("after_max")
            if (amin is not None or amax is not None) and not after_f:
                res(False, f"'{flt}': after_min/after_max need after_filter")
                continue
            try:
                amin = None if amin is None else float(amin)
                amax = None if amax is None else float(amax)
                if (amin is not None and amin < 0) or (amax is not None and amax < 0):
                    raise ValueError("negative bound")
            except (TypeError, ValueError):
                res(False, f"'{flt}': after_min/after_max must be non-negative seconds")
                continue
            if any(x is not None and not isinstance(x, str) for x in (before_f, after_f, same_source, after_simple)):
                res(False, f"'{flt}': before_filter, after_filter, same_source_as and after must be display filters")
                continue
            rel = e.get("relation")
            if rel is not None and rel not in RELATIONS:
                res(False, f"'{flt}': unsupported relation '{rel}' (supported: {', '.join(sorted(RELATIONS))})")
                continue
            ratio_f, ratio_field = e.get("ratio_filter"), e.get("ratio_field", "frame.len")
            if ratio_f is not None:
                if not isinstance(ratio_f, str) or not isinstance(ratio_field, str):
                    res(False, f"'{flt}': ratio_filter and ratio_field must be strings")
                    continue
                if any(x is not None for x in (cf, cv, win, dist, per, gmin, gmax, before_f, after_f, same_source, after_simple, rel)) or ep is not None:
                    res(False, f"'{flt}': ratio_filter is standalone; write count, window, distinct, per-group, spacing or relation checks separately")
                    continue
                numerator, nframes, terr = field_sum(path, flt, ratio_field)
                if terr:
                    res(False, f"tshark rejects filter '{flt}' or field '{ratio_field}': {terr}")
                    continue
                denominator, dframes, terr = field_sum(path, ratio_f, ratio_field)
                if terr:
                    res(False, f"tshark rejects ratio_filter '{ratio_f}' or field '{ratio_field}': {terr}")
                    continue
                n = numerator / denominator if denominator else 0
                rng = f"{lo}..{hi if hi is not None else '∞'}"
                what = (f"'{flt}' totals {numerator:g} {ratio_field} in {nframes} frame(s), ratio {n:.3f} "
                        f"to {denominator:g} in {dframes} frame(s) matching '{ratio_f}', expected {rng}")
                if denominator == 0:
                    what += "; denominator is zero"
                if e.get("claim"):
                    what += f" [claim: {e['claim']}]"
                res(n >= float(e.get("min", 0 if "max" in e else 1)) and (hi is None or n <= float(hi)), what)
                continue
            rows, terr = matches(path, flt, cf, cv, dist or per, rel) if rel else matches(path, flt, cf, cv, dist or per)
            if terr:
                res(False, f"tshark rejects filter '{flt}': {terr}")
                continue
            all_rows = rows
            refs, ref_error = {}, ""
            for rf in dict.fromkeys(x for x in (before_f, after_f, same_source, after_simple) if x):
                refs[rf], ref_error = matches(path, rf)
                if ref_error:
                    res(False, f"tshark rejects relational filter '{rf}': {ref_error}")
                    break
            if ref_error:
                continue
            notes = []
            if before_f:
                rows = rows_before(rows, refs[before_f])
                notes.append(f"before the first frame matching '{before_f}'")
            if after_f:
                rows = rows_after(rows, refs[after_f], amin, amax)
                bounds = ""
                if amin is not None or amax is not None:
                    bounds = f", {amin if amin is not None else 0}..{amax if amax is not None else '∞'} s later"
                notes.append(f"after the last frame matching '{after_f}'{bounds}")
            if same_source:
                rows = rows_same_source(rows, refs[same_source])
                notes.append(f"sharing ip.src, ipv6.src or eth.src with a frame matching '{same_source}'")
            if after_simple:
                rows = rows_following(rows, refs[after_simple])
                notes.append(f"after a frame matching '{after_simple}'")
            unit = f"{cf}{'=' + str(cv) if cv is not None else ''} occurrence(s)" if cf else "frame(s)"
            total = sum(r[1] for r in all_rows)
            rng = f"{lo}..{hi if hi is not None else '∞'}"
            if win is not None:
                n = max_in_window(rows, float(win))
                what = f"'{flt}' matches {total} {unit}, at most {n} in any {win} s window, expected {rng} in {win} s"
            elif dist:
                n = len(set().union(*(r[2] for r in rows))) if rows else 0
                what = f"'{flt}' matches {total} {unit} with {n} distinct {dist} value(s), expected {rng}"
            elif per:
                counts = {}
                for r in rows:
                    for v in r[2]:
                        counts[v] = counts.get(v, 0) + r[1]
                n = min(counts.values()) if counts else 0
                nhi = max(counts.values()) if counts else 0
                what = (f"'{flt}' matches {total} {unit} over {len(counts)} {per} value(s), "
                        f"{n}..{nhi} per value, expected every value in {rng}")
            else:
                n = sum(r[1] for r in rows)
                what = f"'{flt}' matches {n} {unit}, expected {rng}"
            if notes:
                what += "; counted only " + " and ".join(notes)
            if not per:
                nhi = n
            ok = n >= lo and (hi is None or nhi <= int(hi))
            if ep:
                nsrc = len({r[3] for r in rows if r[3]})
                ok = ok and nsrc >= int(ep)
                what += f"; {nsrc} distinct source(s), expected >= {ep}"
            if gmin is not None or gmax is not None:
                gaps = [b[0] - a[0] for a, b in zip(rows, rows[1:])]
                if not gaps:
                    ok = False
                    what += "; spacing needs 2 matches"
                else:
                    g_lo, g_hi = min(gaps), max(gaps)
                    ok = ok and (gmin is None or g_lo >= float(gmin)) and (gmax is None or g_hi <= float(gmax))
                    what += f"; spacing {g_lo:.3f}..{g_hi:.3f} s, expected {gmin if gmin is not None else 0}..{gmax if gmax is not None else '∞'} s"
            if e.get("claim"):
                what += f" [claim: {e['claim']}]"
            res(ok, what)
        entries = fidelity.get(name, [])
        if name in reimpl_traces and not entries:
            res(False, "reimplementation trace has no fidelity entry: cite the source of each wire marker it claims")
        if entries and not isinstance(entries, list):
            res(False, "fidelity entries must be a list")
        elif entries:
            check_fidelity(a.lab, name, path, entries, res)
    out_path = os.path.join(a.lab, "out", "verify.json")
    try:
        merged = json.load(open(out_path)) if os.path.isfile(out_path) else {}
    except (OSError, json.JSONDecodeError):
        merged = {}
    merged.update(report)  # keep earlier traces' results: one file holds the whole mission's evidence
    try:
        with open(out_path + ".tmp", "w") as f:
            json.dump(merged, f, indent=1)
        os.replace(out_path + ".tmp", out_path)
    except OSError:
        pass
    print(f"RESULT {'PASS' if failed == 0 else 'FAIL'} ({failed} failed check(s))")
    sys.exit(0 if failed == 0 else 2)


if __name__ == "__main__":
    main()
