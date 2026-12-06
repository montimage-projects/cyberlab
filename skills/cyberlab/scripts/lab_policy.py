#!/usr/bin/env python3
"""Check a lab's resolved compose model against the cyberlab isolation policy (an allowlist).

Usage:
  docker compose config --format json | lab_policy.py --lab-dir <abs dir> [--lab-dir <alias>]
                                                     [--runner --tools-image <image>]

Reads what `docker compose config --format json` prints (variables and relative paths already
resolved, with MODE/PCAP set to the mode being run) and fails on every key or value that is not
explicitly allowed:

  top level   name (cyberlab-*), services, networks, volumes (named, lab-owned)
  networks    driver bridge, internal: true, driver_opts exactly
              com.docker.network.bridge.inhibit_ipv4: "true" (the host gets no address on the lab
              bridge, so host services are unreachable), name <project>_<key>, labels, and ipam
              either empty or a fake-WAN pool: driver default, one config entry with subnet
              (inside a TEST-NET range: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and
              optionally gateway / ip_range inside it, no options. Pinned ipv4_address values
              must sit inside their network's pool.
  services    image, build (context inside the lab; dockerfile, args, target only), command,
              entrypoint, environment, working_dir, user, depends_on, healthcheck, labels,
              hostname, expose, tmpfs, read_only, init, stop_grace_period, stop_signal, platform,
              pull_policy, stdin_open, tty, cap_add (NET_RAW/NET_ADMIN only), cap_drop, networks
              (declared, internal), network_mode (service:<lab service> or none), volumes (bind
              inside the lab, named lab volumes, tmpfs), restart (no), security_opt
              (no-new-privileges only), mem_limit, pids_limit, cpus, shm_size
  --live-payload  every service except the runner's capture sidecar (named capture, tools image,
              tcpdump) must be hardened: read_only, cap_drop ALL, no cap_add, no-new-privileges,
              pids/mem/cpu limits
  --runner    services generator and capture exist; capture runs tcpdump in the tools image,
              shares a lab service's network namespace and mounts nothing (its trace is copied
              out by `cyberlab run`, so no other process can plant one)

Prints one PASS/FAIL/WARN line per check; exits 0 when nothing failed, 2 when a check failed,
1 on a usage or input error. Symlinks inside the lab are rejected by `cyberlab` before this runs.
"""
import argparse
import math
import ipaddress
import json
import os
import sys

import dockerfile_sources

TOP_KEYS = {"name", "services", "networks", "volumes"}
NET_KEYS = {"name", "driver", "internal", "ipam", "labels", "driver_opts"}
INHIBIT = "com.docker.network.bridge.inhibit_ipv4"
VOL_KEYS = {"name", "labels", "driver"}
SVC_KEYS = {"image", "build", "command", "entrypoint", "environment", "working_dir", "user",
            "depends_on", "healthcheck", "labels", "hostname", "expose", "tmpfs", "read_only",
            "init", "stop_grace_period", "stop_signal", "platform", "pull_policy", "stdin_open",
            "tty", "cap_add", "cap_drop", "networks", "network_mode", "volumes", "restart",
            "profiles",   # compose profiles: cyberlab run sets COMPOSE_PROFILES=<mode>, so a service runs only in its modes
            # live-payload hardening knobs (always allowed; required only under --live-payload)
            "security_opt", "mem_limit", "pids_limit", "cpus", "shm_size"}
BUILD_KEYS = {"context", "dockerfile", "args", "target"}
MOUNT_KEYS = {"type", "source", "target", "read_only", "bind", "volume", "tmpfs"}
NET_OPT_KEYS = {"aliases", "ipv4_address", "ipv6_address"}
ALLOWED_CAPS = {"NET_RAW", "NET_ADMIN"}
IPAM_KEYS = {"driver", "config"}
POOL_KEYS = {"subnet", "gateway", "ip_range"}
# RFC 5737 documentation ranges: never routed on the internet. A lab bridge forwards traffic for
# in-subnet addresses no container holds to the host's routing table (Docker's internal-network
# rule drops only off-subnet destinations), so a public subnet could reach real hosts; these cannot.
FAKE_WAN = tuple(ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))
FAKE_WAN_TEXT = "192.0.2.0/24, 198.51.100.0/24 or 203.0.113.0/24"
SOCK_NAMES = ("docker.sock", "containerd.sock", "podman.sock", "crio.sock")
# security_opt allowlist (entries normalised key=value). Everything else - seccomp/apparmor/label
# profiles, any *=unconfined, label=disable, systempaths=* - would weaken the engine's defaults.
SECURITY_OPTS = {"no-new-privileges", "no-new-privileges=true"}


def die(msg):
    print(f"Error: {msg}", file=sys.stderr)
    sys.exit(1)


class Report:
    def __init__(self):
        self.failed, self.lines = 0, []

    def ok(self, what):
        self.lines.append(f"PASS {what}")

    def fail(self, where, why, fix):
        self.failed += 1
        self.lines.append(f"FAIL {where}: {why}. Fix: {fix}")

    def warn(self, where, why):
        self.lines.append(f"WARN {where}: {why}")


def inside(path, roots):
    p = os.path.normpath(str(path))
    return any(p == r or p.startswith(r + os.sep) for r in roots)


def check_ipam(ipam):
    """(problems, subnet) for a network's ipam block; subnet is None when the block is empty."""
    if ipam in (None, {}):
        return [], None
    if not isinstance(ipam, dict):
        return ["ipam is not a mapping"], None
    problems = []
    if set(ipam) - IPAM_KEYS:
        problems.append(f"ipam key(s) {sorted(set(ipam) - IPAM_KEYS)}")
    if ipam.get("driver", "default") != "default":
        problems.append(f"ipam driver {ipam.get('driver')}")
    pools = ipam.get("config") or []
    if not isinstance(pools, list) or len(pools) != 1 or not isinstance(pools[0], dict):
        return problems + ["ipam needs exactly one config entry (one subnet)"], None
    pool = pools[0]
    if set(pool) - POOL_KEYS:
        problems.append(f"ipam config key(s) {sorted(set(pool) - POOL_KEYS)}")
    try:
        subnet = ipaddress.ip_network(str(pool.get("subnet", "")), strict=True)
    except ValueError:
        return problems + [f"ipam subnet '{pool.get('subnet')}' is not a network address such as 203.0.113.0/24"], None
    if subnet.version != 4 or not any(subnet.subnet_of(n) for n in FAKE_WAN):
        return problems + [f"ipam subnet {subnet} is outside the TEST-NET ranges ({FAKE_WAN_TEXT})"], None
    if "gateway" in pool:
        try:
            gw = ipaddress.ip_address(str(pool["gateway"]))
            if gw not in subnet:
                problems.append(f"ipam gateway {gw} is outside {subnet}")
        except ValueError:
            problems.append(f"ipam gateway '{pool['gateway']}' is not an IPv4 address")
    if "ip_range" in pool:
        try:
            rng = ipaddress.ip_network(str(pool["ip_range"]), strict=True)
            if rng.version != 4 or not rng.subnet_of(subnet):
                problems.append(f"ipam ip_range {rng} is outside {subnet}")
        except ValueError:
            problems.append(f"ipam ip_range '{pool['ip_range']}' is not a network address")
    return problems, (None if problems else subnet)


def build_dockerfile(context, dockerfile, roots, lab_mount=""):
    """Best path to a build's Dockerfile, direct on the host or through the read-only lab mount."""
    dockerfile = dockerfile or "Dockerfile"
    candidates = []
    def at(base):
        return os.path.normpath(dockerfile if os.path.isabs(dockerfile) else os.path.join(base, dockerfile))
    candidates.append(at(context))
    if lab_mount:
        for root in roots:
            if inside(context, [root]):
                candidates.append(at(os.path.join(lab_mount, os.path.relpath(context, root))))
            if os.path.isabs(dockerfile) and inside(dockerfile, [root]):
                candidates.append(os.path.normpath(os.path.join(lab_mount, os.path.relpath(dockerfile, root))))
    for path in candidates:
        if os.path.isfile(path):
            return path
    return candidates[0]


def warn_source_build(name, dockerfile, r, build_args=None):
    parsed = dockerfile_sources.parse_dockerfile(dockerfile, dockerfile_sources.args_dict(build_args))
    if not parsed:
        r.warn(f"service {name}", f"build Dockerfile {dockerfile} is missing or unreadable, so source-fetch pinning was not checked")
        return
    for add in parsed["adds"]:
        if not add.get("checksum"):
            r.warn(f"service {name}", f"Dockerfile line {add['line']} has ADD {add['url']} without --checksum; use ADD --checksum=sha256:<hash> so provenance can pin the source archive")
    if not parsed["has_checksum"]:
        for fetch in parsed["run_fetches"]:
            r.warn(f"service {name}", f"Dockerfile line {fetch['line']} RUN fetches with {fetch['tool']} but the Dockerfile pins no checksum; use ADD --checksum=sha256:<hash> for a pinned archive instead")


def norm_security_opts(svc):
    """security_opt entries as key=value strings (compose also accepts key:value)."""
    opts = svc.get("security_opt") or []
    if isinstance(opts, str):
        opts = [opts]
    return [str(o).strip().replace(":", "=", 1) for o in opts]


def capture_cmd_problems(cap):
    """Why a service is not the runner's tcpdump capture command, or [] when it is."""
    cmd = cap.get("command") or []
    cmd = cmd.split() if isinstance(cmd, str) else [str(c) for c in cmd]
    if cap.get("entrypoint") or not cmd or cmd[0] != "tcpdump" or "-w" not in cmd[:-1]:
        return ["command is not `tcpdump ... -w /cap/<trace>`"]
    if not cmd[cmd.index("-w") + 1].startswith("/cap/"):
        return ["tcpdump does not write under /cap/"]
    return []


def is_capture_sidecar(name, svc, tools_image):
    """True only for the runner's capture service: named capture, the tools image, tcpdump writing
    under /cap/, sharing a lab service's namespace, mounting and building nothing. Anything else -
    including another network_mode service:<x> container - is a payload-capable service."""
    return (name == "capture" and bool(tools_image) and svc.get("image") == tools_image
            and not capture_cmd_problems(svc) and not svc.get("volumes") and not svc.get("build")
            and str(svc.get("network_mode") or "").startswith("service:"))


def check_service(name, svc, ctx, r):
    where = f"service {name}"
    before = r.failed
    extra = sorted(set(svc) - SVC_KEYS)
    if "ports" in extra:
        r.fail(where, "publishes ports to the host", "delete the ports: section; lab hosts talk over the internal network")
        extra.remove("ports")
    if extra:
        r.fail(where, f"key(s) {', '.join(extra)} are not allowed in a lab",
               "remove them; a lab service needs only image/build, command, networks and lab-local volumes")
    nm = svc.get("network_mode")
    if nm is not None:
        if not (nm == "none" or (nm.startswith("service:") and nm.split(":", 1)[1] in ctx["services"])):
            r.fail(where, f"network_mode '{nm}' leaves the lab network",
                   "use the lab's internal network, or service:<a service of this lab>")
    else:
        nets = svc.get("networks") or {}
        if not nets:
            r.fail(where, "has no network, so compose would attach it to a non-internal default network",
                   "add networks: [lab] with lab declared internal: true")
        for n, spec in nets.items():
            if n not in ctx["networks"]:
                r.fail(where, f"uses undeclared network {n}", "declare it under networks: with internal: true")
            if isinstance(spec, dict) and set(spec) - NET_OPT_KEYS:
                r.fail(where, f"network {n} options {sorted(set(spec) - NET_OPT_KEYS)}", "keep only aliases or a fixed address")
            if isinstance(spec, dict) and spec.get("ipv4_address") is not None:
                check_pinned(where, n, spec["ipv4_address"], ctx["subnets"].get(n), r)
    caps = {str(c).upper().removeprefix("CAP_") for c in (svc.get("cap_add") or [])}
    if caps - ALLOWED_CAPS:
        r.fail(where, f"cap_add {','.join(sorted(caps - ALLOWED_CAPS))} is not allowed", "keep cap_add to NET_RAW and NET_ADMIN")
    bad_opts = [o for o in norm_security_opts(svc) if o not in SECURITY_OPTS]
    if bad_opts:
        r.fail(where, f"security_opt {', '.join(bad_opts)} is not allowed (it would weaken the engine's default confinement)",
               'keep security_opt to ["no-new-privileges:true"]; never set seccomp/apparmor/label profiles, *=unconfined or systempaths')
    restart = str(svc.get("restart") or "no")
    if restart != "no":
        r.fail(where, f"restart: {restart} can restart the lab outside a run", "remove restart:")
    b = svc.get("build")
    if b is not None:
        b = b if isinstance(b, dict) else {"context": b}
        if set(b) - BUILD_KEYS:
            r.fail(where, f"build option(s) {', '.join(sorted(set(b) - BUILD_KEYS))} are not allowed",
                   "keep build to context, dockerfile, args and target")
        if not inside(b.get("context", ""), ctx["roots"]):
            r.fail(where, f"build context {b.get('context')} is outside the lab directory",
                   "put the generator's Dockerfile in a folder of the lab")
        else:
            df = b.get("dockerfile") or "Dockerfile"
            host_df = os.path.normpath(df if os.path.isabs(df) else os.path.join(b.get("context", ""), df))
            if not inside(host_df, ctx["roots"]):
                r.fail(where, f"build dockerfile {df} is outside the lab directory",
                       "keep the Dockerfile inside the lab so its source pinning can be checked and recorded")
            else:
                warn_source_build(name, build_dockerfile(b.get("context", ""), df,
                                                         ctx["roots"], ctx.get("lab_mount", "")), r, b.get("args"))
    for vol in svc.get("volumes") or []:
        src, tgt, typ = str(vol.get("source") or ""), str(vol.get("target") or ""), vol.get("type")
        if set(vol) - MOUNT_KEYS:
            r.fail(where, f"mount option(s) {sorted(set(vol) - MOUNT_KEYS)} on {tgt}", "use plain bind or volume mounts")
        if any(s in src or s in tgt for s in SOCK_NAMES):
            r.fail(where, f"mounts a container-engine socket ({src or tgt})", "never give a lab container the engine")
        elif typ == "bind" and not inside(src, ctx["roots"]):
            r.fail(where, f"bind-mounts {src}, outside the lab directory", "mount only files under the lab directory")
        elif typ == "volume" and src not in ctx["volumes"]:
            r.fail(where, f"mounts volume {src} that this lab does not declare", "declare it under volumes:")
        elif typ not in ("bind", "volume", "tmpfs"):
            r.fail(where, f"mount type {typ}", "use bind (inside the lab), volume or tmpfs")
    if r.failed == before:
        r.ok(where)


def check_pinned(where, net, addr, subnet, r):
    fix = f"pin an address inside the network's ipam subnet ({FAKE_WAN_TEXT}), or drop ipv4_address"
    if subnet is None:
        r.fail(where, f"pins ipv4_address {addr} on network {net}, which has no valid fake-WAN ipam subnet", fix)
        return
    try:
        ip = ipaddress.ip_address(str(addr))
    except ValueError:
        r.fail(where, f"ipv4_address '{addr}' on network {net} is not an IPv4 address", fix)
        return
    if ip not in subnet or ip in (subnet.network_address, subnet.broadcast_address):
        r.fail(where, f"ipv4_address {ip} is not a usable host address of {subnet} (network {net})", fix)


def check_runner(services, tools_image, r):
    missing = [s for s in ("generator", "capture") if s not in services]
    if missing:
        r.fail("runner", f"missing service(s) {', '.join(missing)}",
               "copy a template (cyberlab templates): run waits for generator and stops capture")
        return
    cap = services["capture"] or {}
    bad = []
    if tools_image and cap.get("image") != tools_image:
        bad.append(f"image {cap.get('image')} is not the tools image {tools_image}")
    bad += capture_cmd_problems(cap)
    if cap.get("volumes") or cap.get("build"):
        bad.append("capture mounts volumes or is built")
    if not str(cap.get("network_mode") or "").startswith("service:"):
        bad.append("capture does not share the victim's network namespace")
    if bad:
        r.fail("runner capture", "; ".join(bad), "copy the capture service from a template, changing only its BPF filter")
    else:
        r.ok("runner services generator, capture (tcpdump in the tools image)")


def _positive_int(value):
    """An int strictly greater than 0, else None. Rejects None, 0, -1 (Docker's 'unlimited'),
    negatives and non-ints. Docker treats pids_limit: -1 as unbounded, so bool(-1) being True must
    not count as 'a limit is set'."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if value > 0 else None


def _positive_quantity(value):
    """A positive memory size (bytes int, or a string like '512m'/'1g'/'1073741824'), else None.
    Rejects None, 0, -1 and negatives, so mem_limit: -1 (unlimited) or 0 never passes."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value if value > 0 and math.isfinite(value) else None
    if not isinstance(value, str):
        return None
    s = value.strip().lower()
    if not s:
        return None
    units = {"b": 1, "k": 1024, "kb": 1024, "m": 1024 ** 2, "mb": 1024 ** 2,
             "g": 1024 ** 3, "gb": 1024 ** 3, "t": 1024 ** 4, "tb": 1024 ** 4}
    num, unit = s, ""
    for u in sorted(units, key=len, reverse=True):
        if s.endswith(u):
            num, unit = s[: -len(u)], u
            break
    try:
        n = float(num)
    except ValueError:
        return None
    n *= units.get(unit, 1)
    return n if n > 0 and math.isfinite(n) else None


def _positive_cpus(value):
    """A positive CPU fraction (float/int, or a numeric string like '1.5'), else None.
    Rejects None, 0, -1 and negatives."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value if value > 0 and math.isfinite(value) else None
    if not isinstance(value, str):
        return None
    try:
        n = float(value.strip())
    except (ValueError, AttributeError):
        return None
    return n if n > 0 and math.isfinite(n) else None


def check_live_payload(name, svc, r):
    """Hardening checklist a live-payload service (one that runs a working payload) must meet, on
    top of the base policy. references/safety.md, "Live-payload mode". The capture sidecar shares a
    lab service's network namespace and only runs tcpdump in the tools image, so it is exempt
    (is_capture_sidecar); every other service, network_mode service:<x> included, must comply."""
    where = f"live-payload {name}"
    before = r.failed
    if svc.get("read_only") is not True:
        r.fail(where, "is not read_only, so a payload can write the container filesystem",
               "set read_only: true and give any writable path as tmpfs")
    caps = {str(c).upper().removeprefix("CAP_") for c in (svc.get("cap_drop") or [])}
    if "ALL" not in caps:
        r.fail(where, "does not cap_drop ALL", "set cap_drop: [ALL]")
    if svc.get("cap_add"):
        r.fail(where, f"adds capabilities {svc.get('cap_add')} a live-payload service must not have",
               "remove cap_add from a live-payload service")
    opts = norm_security_opts(svc)
    if not set(opts) & SECURITY_OPTS:
        r.fail(where, "does not set no-new-privileges", 'add security_opt: ["no-new-privileges:true"]')
    if "seccomp=unconfined" in opts:
        r.fail(where, "runs seccomp=unconfined, so the kernel syscall filter is off",
               "drop seccomp=unconfined; let the engine apply its default seccomp profile")
    other = [o for o in opts if o not in SECURITY_OPTS and o != "seccomp=unconfined"]
    if other:
        r.fail(where, f"sets security_opt {', '.join(other)}, outside the live-payload allowlist (no-new-privileges only)",
               "remove it; a live-payload service keeps the engine's default seccomp/AppArmor/SELinux confinement")
    if _positive_int(svc.get("pids_limit")) is None:
        r.fail(where, f"sets no positive pids_limit (got {svc.get('pids_limit')!r}), so a fork bomb "
               "in the payload is unbounded; -1 and 0 mean unlimited in Docker",
               "set pids_limit to an integer > 0, e.g. pids_limit: 512")
    if _positive_quantity(svc.get("mem_limit")) is None:
        r.fail(where, f"sets no positive mem_limit (got {svc.get('mem_limit')!r}); -1 and 0 are unbounded",
               "set mem_limit to a positive size, e.g. mem_limit: 512m")
    if _positive_cpus(svc.get("cpus")) is None:
        r.fail(where, f"sets no positive cpus bound (got {svc.get('cpus')!r}); -1 and 0 are unbounded",
               "set cpus to a positive fraction, e.g. cpus: 1.0")
    if not svc.get("tmpfs"):
        r.warn(where, "declares no tmpfs; a read_only payload container usually needs a writable tmpfs for /tmp")
    if r.failed == before:
        r.ok(where + " hardened (read_only, cap_drop ALL, no-new-privileges, seccomp on, pids/mem/cpu limits)")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--lab-dir", action="append", required=True, help="absolute lab directory (repeat for an alias)")
    ap.add_argument("--runner", action="store_true", help="also check the generator/capture contract")
    ap.add_argument("--live-payload", action="store_true",
                    help="also require the hardening checklist for a lab that runs a working payload")
    ap.add_argument("--tools-image", default="", help="image the capture service must use")
    ap.add_argument("--lab-mount", default="", help="path where the lab directory is mounted inside this container")
    ap.add_argument("--config", help="read the compose JSON from this file instead of stdin")
    a = ap.parse_args()
    roots = [os.path.normpath(d) for d in a.lab_dir]
    if not all(os.path.isabs(d) for d in roots):
        die("--lab-dir must be absolute; pass \"$(cd <lab> && pwd)\"")
    raw = open(a.config).read() if a.config else sys.stdin.read()
    if not raw.strip():
        die("no compose JSON on stdin. Pipe `docker compose config --format json` into this script.")
    try:
        cfg = json.loads(raw)
    except json.JSONDecodeError as e:
        die(f"compose JSON does not parse ({e}). Run `docker compose config` in the lab to see why.")

    r = Report()
    name = cfg.get("name") or ""
    if name.startswith("cyberlab-"):
        r.ok(f"project {name}")
    else:
        r.fail("project", f"name '{name}' does not start with cyberlab-", "set name: cyberlab-<lab>")
    if set(cfg) - TOP_KEYS:
        r.fail("top level", f"key(s) {', '.join(sorted(set(cfg) - TOP_KEYS))} are not allowed",
               "a lab declares only name, services, networks and volumes")

    networks = cfg.get("networks") or {}
    subnets = {}
    if not networks:
        r.fail("networks", "none declared", f"declare networks: {{ lab: {{ driver: bridge, internal: true, driver_opts: {{ {INHIBIT}: \"true\" }} }} }}")
    for n, spec in networks.items():
        spec, problems = spec or {}, []
        if set(spec) - NET_KEYS:
            problems.append(f"key(s) {sorted(set(spec) - NET_KEYS)}")
        if spec.get("driver", "bridge") != "bridge":
            problems.append(f"driver {spec.get('driver')}")
        if spec.get("internal") is not True:
            problems.append("internal is not true, so containers can reach the host LAN and the internet")
        if spec.get("name", f"{name}_{n}") != f"{name}_{n}":
            problems.append(f"name {spec.get('name')} points at a network outside the lab")
        ipam_problems, subnets[n] = check_ipam(spec.get("ipam"))
        problems += ipam_problems
        opts = spec.get("driver_opts") or {}
        if str(opts.get(INHIBIT, "")).lower() != "true":
            problems.append(f"driver_opts {INHIBIT} is not \"true\", so the host keeps an address on the bridge and its services are reachable from the lab")
        if set(opts) - {INHIBIT}:
            problems.append(f"other driver_opts {sorted(set(opts) - {INHIBIT})}")
        if problems:
            r.fail(f"network {n}", ", ".join(problems),
                   f"declare it as {{ driver: bridge, internal: true, driver_opts: {{ {INHIBIT}: \"true\" }} }}, "
                   f"plus at most ipam: {{ config: [ {{ subnet: <inside {FAKE_WAN_TEXT}> }} ] }}")
        else:
            r.ok(f"network {n} internal" + (f", fake-WAN subnet {subnets[n]}" if subnets[n] else ""))

    volumes = cfg.get("volumes") or {}
    for v, spec in volumes.items():
        spec = spec or {}
        if set(spec) - VOL_KEYS or spec.get("driver", "local") != "local" or spec.get("name", f"{name}_{v}") != f"{name}_{v}":
            r.fail(f"volume {v}", "external, renamed, or with a driver or driver_opts",
                   "declare a plain lab-owned volume, or bind-mount a folder of the lab")

    services = cfg.get("services") or {}
    if not services:
        r.fail("services", "none declared", "add victim, generator and capture services")
    ctx = {"services": set(services), "networks": set(networks), "volumes": set(volumes), "roots": roots,
           "subnets": subnets, "lab_mount": a.lab_mount}
    for s, spec in services.items():
        spec = spec or {}
        check_service(s, spec, ctx, r)
        img = str(spec.get("image") or "")
        if img and "@sha256:" not in img and (img.endswith(":latest") or ":" not in img.split("/")[-1]):
            r.warn(f"service {s}", f"image {img} is not pinned to a tag or digest")
    if a.runner:
        check_runner(services, a.tools_image, r)
    if a.live_payload:
        confined = [s for s, spec in services.items() if not is_capture_sidecar(s, spec or {}, a.tools_image)]
        r.lines.append("--- live-payload hardening (references/safety.md): every network is already internal with inhibit_ipv4, so no route out and no DNS")
        for s in confined:
            check_live_payload(s, services.get(s) or {}, r)

    print("\n".join(r.lines))
    if r.failed:
        print(f"RESULT FAIL ({r.failed} policy violation(s)): the lab was not started.")
        sys.exit(2)
    print("RESULT PASS isolation policy")


if __name__ == "__main__":
    main()
