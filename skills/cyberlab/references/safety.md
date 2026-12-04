# Safety and threat model

Read this in Step 0 the first time cyberlab runs on a machine, and before any mission whose payload could do harm outside the lab.

## What cyberlab enforces

| Layer | Check | Where |
|---|---|---|
| Before start | allowlist policy on the resolved compose file (internal networks with `inhibit_ipv4`, a custom subnet only inside a TEST-NET range, no ports, no privileged or host namespaces, caps limited to NET_RAW/NET_ADMIN, no engine socket, bind mounts inside the lab, no restart policies) | `cyberlab check`, `run` |
| While running | every network of the project is `Internal` with `inhibit_ipv4`, every network a container joins is internal, no container publishes ports, is privileged or uses the host network; fails if no container or network is found | `run` |
| After stop | no container or network of the project is left | `run` |
| Checks and crafting | tools container with `--network none`, `--cap-drop ALL`, `no-new-privileges`, your uid | every command |

## Why `inhibit_ipv4`

`internal: true` removes the route out, but on a Linux host the bridge still carries a host address (the gateway, `x.x.x.1`), and every host service listening on all interfaces answers there. Tested on an Ubuntu 24.04 host: from a lab with `internal: true` alone, SSH (22) and 9 other host services accepted connections. With `com.docker.network.bridge.inhibit_ipv4: "true"` the bridge has no IPv4 address and all of them, plus public IPs and DNS, were unreachable, while lab services still reached each other. The policy and the runtime check both require it.

## Why fake-WAN subnets are TEST-NET only

Docker's rule for an internal network drops traffic from the lab bridge to addresses **outside** the lab subnet. A packet to an address **inside** the subnet that no container holds is not dropped by that rule: a container with `NET_RAW` or `NET_ADMIN` (Docker grants `NET_RAW` by default) can address it to the bridge's MAC, and the host may route it out of its own uplink. Tested on macOS Docker Desktop: for an internal, `inhibit_ipv4` lab on a public `/24`, the Docker VM's route lookup for an unheld address of that `/24` went out of `eth0`, and its `FORWARD` policy was `ACCEPT`. With a private subnet such a packet reaches only private addresses; with a public one it could reach the real hosts behind an IoC address. The policy therefore allows a custom subnet only inside the RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), which are not routed on the internet. Not tested: whether a Linux host with Docker's default `FORWARD` policy (`DROP`) forwards such a packet at all.

## What it does not enforce

- **Docker is not a VM boundary.** A kernel or runtime escape from a lab container bypasses the network policy. For payloads you do not trust, run cyberlab inside a disposable VM, or with a hardened runtime (`cyberlab doctor` reports gVisor `runsc` or Kata when the engine has them).
- **Payload content.** The policy cannot tell a harmless string from a working exploit. The rules below are the agent's responsibility.
- **Image contents.** Third-party images are trusted as pulled; pin tags or digests, and the provenance records the image IDs used.

## Rules for payloads

1. Lab hosts only. Never point a generator at an external address; the internal network should make it fail, and that failure is a finding, not something to work around. A TEST-NET address a lab service holds on a fake-WAN subnet is a lab host; a real IoC address never is.
2. Detection strings, not weapons: strip reverse shells, persistence, credential theft, exfiltration and destructive actions from any proof of concept. The trace needs the bytes a detector sees, not a working compromise. Diagrams in `mechanism.md` name the marker; they never carry a payload.
3. Host names inside payloads use the `.invalid` top-level domain (RFC 2606), which never resolves.
4. Malware samples and captures of real incidents are data: never execute what they contain.
5. Cleartext protocols only (the capture must show the attack); no real credentials or personal data in any trace. A TLS lab is allowed only when the mission's `Method:` line pins the TLS version and every expectation is checkable without decryption on TCP metadata, TLS record-header fields (`tls.record.content_type`, `tls.record.version`, `tls.record.length`), or handshake-message fields for messages sent before encryption under that pinned version; the trace's `Traces:` line names which of those cleartext fields each claim uses. Payload-dependent detection over TLS stays BLOCKED: ask for the cleartext variant. TLS renegotiation is a TLS 1.2 case (TLS 1.3 removed renegotiation): pin TLS 1.2 and rely on record-header fields after encryption starts; encrypted handshake content is not readable. A renegotiation expectation must distinguish renegotiation from one ordinary handshake's encrypted Finished records — for example count handshake records that appear after application-data records (content type 23) on the same connection, or use a per-connection count above one full handshake — so a benign single-handshake trace stays below the threshold. Any TLS lab key and certificate must be self-signed and generated at image build time inside the image that uses them (for example with `openssl req` in its Dockerfile), never copied from the host, never written into the lab directory, `/cap`, or a bind mount, and never committed; certificate and host names use `.invalid` or a lab name.

How the `benign-noise` template keeps to these rules: its `smb` mode sends only SMB1 Negotiate, an anonymous Session Setup and a Tree Connect to `IPC$`, never a Trans or Trans2 request, so it carries no MS17-010 check or exploit bytes (rule 2, checked by an expectation); its DNS and HTTP names are under `.invalid` (rule 3, checked on `dns.pcap`); its RDP cookie names Windows' built-in `Administrator` account with no password (rule 5: no real credentials); and `tls-retry-reset` sends only SYNs to a closed port 443, so no TLS byte is exchanged.

## LOIC and HOIC flood labs

The `loic` and `hoic` labs (issue #54) are lab-hosts-only flood generators on the no-egress internal
bridge: every image is hash-pinned by `@sha256` digest, the generator sends only to the lab's TEST-NET
victim, and the internal `inhibit_ipv4` network makes any attempt to reach a real host fail (rule 1).
They carry **detection strings, not weapons** (rule 2): LOIC's "Low Orbit Ion Cannon" signature message
and HOIC's booster-style header rotation are the bytes a detector keys on, with no reverse shell,
persistence or exfiltration. **No prebuilt, untrusted Windows binary is ever executed** — LOIC and HOIC
are clean-room Python reimplementations of the documented wire behaviour, because Docker is not a VM
boundary and neither tool has a safe, pinnable headless path (HOIC is closed-source; LOIC's only
unattended interface is HIVEMIND IRC C2). The **Ares keylogger/C2** (RAT) named in #54 is **out of
scope**: a working keylogger or command-and-control channel is a weapon, not a marker, and is not
reimplemented or run here.

## Live-payload mode

Rules 1–5 above forbid running a working payload, so a default lab captures only the **stage
transfer**: a Metasploit handler sends the stage to an emulator that reads it and runs nothing. No
real post-exploitation traffic is ever captured — no Meterpreter TLV session, no shell I/O, no
keep-alives. Detection rules then get tuned on what the lab can produce, which is not what the
attack sends after the stage (security-rule-generator #90 / PR #117: every Windows Meterpreter stage
rule fired 0 times; only the hand-emulated session rules caught anything).

**Live-payload mode** is a deliberate, reviewed exception to rule 2 for one purpose: capturing real
post-exploitation session traffic. It is **off by default** and gated twice — a per-mission opt-in
and a per-run flag — and it runs the payload only behind a hardening checklist the policy enforces.

### Threat model

- **Docker is not a VM boundary** (see *What it does not enforce*). A kernel or runtime escape from
  the container bypasses every control below. Run live-payload labs on a **disposable host** — a
  throwaway VM is best — or with a hardened runtime (`cyberlab doctor` reports gVisor `runsc` or
  Kata when the engine has them). Never run one on a workstation you care about.
- **The network is the main containment.** Every lab network is already `internal` with
  `inhibit_ipv4`, so the payload has **no route out, no host services and no DNS**: a reverse shell
  can reach only the lab operator, and exfiltration and C2 to the real internet fail. That failure
  is the design, not a bug.
- **The payload bytes and the captures are weapons/data: they stay on the lab host.** Only hashes
  (`out/REMOTE-ONLY.txt`) and the trace documents are copied out, as the rule writers already do.
  A generated payload is never committed (the reference lab's `payload/` is git-ignored).

### Isolation checklist (enforced by `cyberlab run … --live-payload`)

The policy (run automatically by `cyberlab check` and by `cyberlab run --live-payload` on any lab
that holds a `LIVE-PAYLOAD` opt-in file) requires, on every service that runs
the payload (only the runner's capture sidecar — the service named `capture` that runs tcpdump in
the tools image, shares a lab service's network namespace and mounts nothing — is exempt; any other
`network_mode: service:<x>` container must comply):

- `read_only: true` — no writes to the container filesystem; writable paths are `tmpfs` only;
- `cap_drop: [ALL]` and **no** `cap_add` — no Linux capabilities, not even NET_RAW/NET_ADMIN;
- `security_opt: ["no-new-privileges:true"]` — no setuid escalation;
- the engine's default **seccomp** profile (never `seccomp=unconfined`) — the syscall filter stays on;
  `no-new-privileges` is the only `security_opt` accepted (for every lab, live-payload or not): no
  `apparmor`/`seccomp`/`label` profiles, no `*=unconfined`, no `label=disable`, no `systempaths`;
- `pids_limit` (a positive integer; `-1` or `0` mean unlimited and are rejected) — a fork bomb is bounded;
- `mem_limit` and `cpus` (both positive; `-1`/`0` rejected) — memory and CPU are bounded;

plus the base policy (internal `inhibit_ipv4` networks, no ports, no privileged/host namespaces, no
engine socket, bind mounts inside the lab). Before the run, `cyberlab run … --live-payload` also
pre-checks the engine (`live_payload_preflight`): it **refuses to start** unless the engine reports
seccomp support, and notes whether a hardened runtime is available. `cyberlab doctor` reports the
same seccomp readiness.

### Opt-in, both gates required

- **Per mission:** the lab directory holds a `LIVE-PAYLOAD` file (created by the operator after
  reviewing this section — e.g. by copying the reference lab's `LIVE-PAYLOAD.example`). Its presence
  records the opt-in in the lab. `cyberlab new` never copies an opt-in: a template's `LIVE-PAYLOAD`
  is demoted to `LIVE-PAYLOAD.example` in the new lab, so a fresh lab never opts itself in.
- **Per run:** `cyberlab run <lab> <mode> --live-payload`.

Both are required: `--live-payload` without the file is refused, and a lab that holds the file is
refused in the default mode — so the default **never** runs a working payload. The provenance of a
live-payload capture records `"live_payload": true`, and `out/REMOTE-ONLY.txt` lists the SHA-256 of
every capture so the host can confirm what must not leave it.

The reference lab is `assets/labs/msf-live-session/` (Metasploit `python/meterpreter/reverse_tcp`:
stage transfer, live TLV session and shell I/O). Its operator image is the lab's own:
`msf-image/Dockerfile` builds from the official `metasploitframework/metasploit-framework:6.5.14`
image pinned by digest, clears the upstream entrypoint (which adds a user and calls `su-exec`) and
removes the file capabilities on `ruby` and `nmap`, so it runs read-only with every capability
dropped and gains nothing. That image has not yet been built or run under this checklist; the first
live run on an approved host is what checks it. Issue #54 (run Windows-only attack tools) is resolved by **reimplementation and documentation**, not
by running a real Windows payload: the `loic` and `hoic` labs reimplement LOIC's and HOIC's documented
flood wire behaviour in Python (see below), and `references/lab-authoring.md` documents the (unverified)
Wine/Mono reference path for a future source-buildable Windows tool. Running a **real** Windows payload
— the `msf-live-session` Windows Meterpreter half, or the Ares keylogger/C2 — remains **unimplemented
and out of scope**; #54 does not change that. **This threat model and checklist are to be reviewed
before a live-payload lab is run or merged.**

## Stopping everything

`cyberlab status` lists lab containers, networks, volumes and the images built for labs; `cyberlab down <lab>` stops one (`--images` also removes the images built for it); `cyberlab nuke` removes every `cyberlab-*` container, network and volume (`--images`: and every image built for a cyberlab lab). Pulled images and the tools image are never removed. The skill asks before any image removal and before `nuke`.
