# Building and adapting a lab

Read this in Step 4 when the generator is a lab. Start from the closest template (`cyberlab templates`), change only what the mission needs, then run `cyberlab check <lab>` until it prints `RESULT PASS`.

Contents: [The contract](#the-contract) · [Templates](#templates) · [Adapting](#adapting-a-template) · [Source-built tool images](#source-built-tool-images) · [Version-pinned images](#version-pinned-tool-images-era-matched-traces) · [Windows-only tool images (Wine/Mono)](#windows-only-tool-images-winemono--reference-pattern) · [Fake-WAN addresses](#fake-wan-addresses) · [Adding a trace](#adding-a-trace) · [Attaching benign scenarios](#attaching-benign-scenarios) · [NAT and firewall topologies](#nat-and-firewall-topologies) · [Private-to-outside addressing](#private-to-outside-addressing) · [Isolation policy](#isolation-policy) · [Failures seen before](#failures-seen-before)

## The contract

`cyberlab run <lab> <mode>` drives every lab the same way:

| Part | Requirement |
|---|---|
| `name:` | `cyberlab-<lab>` (`cyberlab new` sets it; teardown and `nuke` find labs by it) |
| network | one network: `driver: bridge`, `internal: true`, `driver_opts: { com.docker.network.bridge.inhibit_ipv4: "true" }`, optionally a fake-WAN `ipam` subnet ([below](#fake-wan-addresses)); a NAT topology has two such networks and only its gateway joins both ([NAT and firewall topologies](#nat-and-firewall-topologies)); no `ports:` anywhere |
| `victim` | the server under test, on the lab network |
| `capture` | `image: ${CYBERLAB_TOOLS:-cyberlab/tools:local}`, `network_mode: "service:victim"`, `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/${PCAP}.pcap <bpf>`, healthcheck `test -s /cap/${PCAP}.pcap` (the trace stays inside the container until `run` copies it to `out/`) |
| `generator` | the client/attacker; reads `${MODE}`, `depends_on` capture `service_healthy`, sleeps ~2 s, does its work, **exits 0** on success and non-zero on failure |
| source services (optional) | a multi-source mission adds `attacker-1` ... `attacker-N` (or `client-a`, `client-b`) pinned to distinct addresses, each reading a per-source rate/jitter from env (`ATTACK_RATE`, `JITTER`, `ATTACK_SECONDS`); the single `generator` coordinates them (waits for every source's done-file on a shared volume) and sends nothing, so the run still gates on one service. `ATTACKERS` caps the sending sources (attacker-1..attacker-ATTACKERS); a benign trace sends from attacker-1 only, and provenance records just the sources that send. A bad knob fails the source rather than defaulting. expect.json thresholds are fixed, so keep them equal to the compose defaults (per-source `min` = ATTACK_RATE×ATTACK_SECONDS, `endpoints` and distinct `min` = ATTACKERS) and update them whenever a default changes |

`run` checks the policy, starts the lab, records the address Docker gave each service (`NOTE address generator=…, victim=…`: they change on every run), checks the running containers and network, waits for `generator` (`CYBERLAB_TIMEOUT`, default 300 s), waits 2 s for libpcap to flush, stops `capture` and fails if tcpdump reports any packet dropped by the kernel, tears everything down, checks nothing is left, writes `out/<mode>.pcap`, `out/<mode>.provenance.json` (command, `MODE`/`PCAP`, resolved services and their addresses, image IDs and registry digests, Dockerfile base images, sha256 of every lab file, tool and Docker versions) and `out/<mode>.generator.log`, verifies the trace against `expect.json`, then writes `out/<mode>.md`, the trace's document: it opens with who is who (each address, its role and lab service) and draws the exchange as Mermaid diagrams.

Keep the service names `generator` (attacker or client) and `victim` (victim or server): the trace document names the parties from them. Start the generator with its ~2 s sleep, so it still runs when `run` reads its address.

## Templates

| Template | Modes | Pattern it shows |
|---|---|---|
| `arp-mitm` | attack, benign | userspace ARP-poisoning relay between two hosts; no kernel forwarding |
| `arp-binding-baseline` | attack, benign | baseline learning window, then a userspace ARP IP-MAC binding deviation |
| `multi-client-baseline` | new-port, new-port-benign, rate-spike, rate-spike-benign | two benign clients keep an HTTP baseline while the generator adds a victim port or spikes its rate |
| `rtp-video-injection` | attack, benign | pinned RTSP/RTP camera stand-in streaming a generated test pattern; userspace ARP-poisoning relay injects same-SSRC RTP packets with a sequence discontinuity |
| `ftp-bruteforce` | attack, benign | victim **built** from a pinned base (`victim-image/`); stdlib client on `python:3.12-slim` |
| `h2c-rapid-reset` | attack, benign | generator image **built** from `./generator-image` when a library is needed; cleartext h2c |
| `http-payloads` | attack, benign | attack strings from `payloads/<mode>.jsonl`; the victim executes nothing |
| `port-scan` | attack, benign | stdlib socket scan; capture of all TCP |
| `protocol-capture` | capture | a protocol's own server and client (Redis example) exercising every message type |
| `saddam-ssdp` | attack, benign | pinned-source Saddam generator on Python 2.7; SSDP reflector, spoofing and amplification-ratio expectation |
| `sfuzz` | attack-tcp, attack-udp, benign | real pinned-source Simple-Fuzzer (SFuzz `-T` TCP / `-U` UDP) built from a pinned commit on a digest-pinned Debian; victim on a pinned `python:3.12-slim` digest |
| `thc-ssl-dos` | attack, benign | real THC-SSL-DOS 1.4 binary built from a pinned source archive; TLS-renegotiation flood against an `openssl s_server` pool pinned to TLS 1.2 |
| `mirai-telnet` | scan, bruteforce, benign | clean-room Python reimplementation of Mirai's documented scanner + telnet brute-force wire behaviour (no bot/C2); BusyBox telnetd victim on a pinned Alpine digest |
| `ddos-multi-source` | attack, benign | 10 pinned attacker sources flood one nginx victim at a per-source rate with jitter; one gating generator waits for every source |
| `loic` | tcp, udp, http, benign | clean-room Python reimplementation of LOIC's documented TCP/UDP/HTTP flood wire behaviour (**not** the real tool); each attack trace carries LOIC's "Low Orbit Ion Cannon" signature; a UDP sink absorbs the udp-mode datagrams; every image digest-pinned |
| `hoic` | http, benign | clean-room Python reimplementation of HOIC's documented booster-style HTTP flood (randomized User-Agent/Referer/URL rotation across concurrent GETs; **not** the real tool); every image digest-pinned |
| `nat-gateway` | attack, benign, attack-one-to-one, attack-scan | two attackers and three benign users on an outside network reach the victim only through a NAT gateway container (DNAT port-forward, then MASQUERADE or one SNAT address per source); capture on the inside; `INSIDE_HOSTS` scan targets |
| `metasploit-stage-4x` | python-stage, windows-stage, benign | version-pinned (era-matched): a Metasploit 4.15.0 (2017) source image stages a payload reverse_tcp; captures the plain-source Python stage and the length-prefixed Windows stage, with an inert stage body (no working payload) |
| `dns` | dns-fastflux, dns-benign | real BIND 9.18 authoritative server whose fast-flux name rotates a 5-address TTL-30 A set every 2 s (nsupdate), vs normal-TTL lookups; dig client; Debian 12 packages pinned (from the US26 batch-3 G4 dns lab) |
| `c2-http` | faketls, tls-benign, sandcat, sandcat-benign, covenant, msf-http, regsvr32, http-benign, xmrig, xmrig-benign | C2 reimplementation pack with source-cited `fidelity` entries: FakeTLS (raykaryshyn/FakeTLS @a8895ce), Caldera Sandcat HTTP beacon (mitre/sandcat @1a68819, Chrome/60 UA), Covenant GruntHTTP (cobbr/Covenant @15b1fad), Metasploit reverse_http stager (rapid7/metasploit-framework @e5ae2aa, URI checksum8 92, >=5 chars), regsvr32 .sct fetch (LOLBAS technique) and XMRig Stratum (xmrig/xmrig @05dd6dc), each with a same-protocol benign mode; servers gated by compose profiles (<=4 containers/mode); from the US26 batch-3 labs |
| `samba-ad` | dcsync, psexec, qwinsta, trust-discovery, share-removal, smb-collection, smb-collection-benign, winreg-modify, winreg-query, dcshadow, gpo-discovery, benign | real Samba 4.19.5 AD DC (realm LAB.TEST) vs an impacket 0.12.0 domain client: Windows AD protocol markers — DRSUAPI DCSync opnum 3 (T1003.006), SVCCTL service create (T1569.002), TSTS session enum (T1033), LDAP trust (T1482) and GPO (T1615) discovery, SMB collection (T1039), WINREG BaseRegSetValue opnum 22 (T1112) and a DCShadow DRSUAPI ReplicaAdd opnum 5 (T1207) — plus a benign domain-activity trace; the DC answers or refuses, the client request is the marker; `dcshadow` and `winreg-modify` are reimplementations (mimikatz / reg.exe, Windows-only) with source-cited `fidelity` entries citing impacket @impacket_0_12_0, mimikatz and the Wireshark DRSUAPI dissector (from the US26 batch-3 G1 + batch-2 samba-ad labs) |
| `smtp-delivery` | internal-phish, phish-attachment, email-enum, email-bomb, benign-mail | real Postfix victim + swaks/python client over SMTP: internal spear-phishing (T1534), an inert macro-doc attachment (T1566.001), SMTP recipient enumeration (T1589.002, a Metasploit `smtp_enum` reimplementation @8c48123 with source-cited `fidelity` entries) and email bombing (T1667) vs benign mail (from the US26 batch-3 G2 smtp-delivery lab) |
| `http-delivery` | driveby-html-compiler, driveby-exe-download, webshell, phish-link-download, benign-browse | real Apache victim + curl client over HTTP: an HTA drive-by page (T1189 HTML Exploit I), an inert executable download (T1189 HTML Exploit II), an inert cmd= web shell (T1505.003) and a double-extension phishing-link payload (T1566.002) vs benign browsing; documented-behaviour technique reproductions, no `fidelity` block (see the lab's mission Log) (from the US26 batch-3 G2 http-delivery lab) |
| `ftp` | ftp-c2-download, ftp-lateral-upload, ftp-lateral-download, ftp-benign | tool transfer over FTP with a tnftp client: an inert .exe fetched from a Metasploit `auxiliary/server/ftp` reimplementation (T1105, @b461f08 = tag 6.4.0, 14 source-cited `fidelity` entries), pushed to and pulled from a real vsftpd 3.0.5 host (T1570), vs normal FTP file use (from the US26 batch-3 G4 ftp lab) |
| `tftp` | tftp-os-image, tftp-os-upload, tftp-config | TFTP boot image from a rogue server with the real tftp-hpa 5.2 client and tftpd-hpa 5.2 server: an inert Cisco IOS image name read (octet RRQ, 97 DATA blocks) and overwritten (octet WRQ, 33 blocks, server ACKs the last) (T1542.005), vs a normal netascii config fetch; no reimplementation (from the US26 batch-3 G4 tftp lab) |
| `snmp` | snmp-enum, snmp-nms, snmp-nms-public | SNMP MIB dump against a real net-snmp 5.9.4 agent (T1602.001): a Metasploit `auxiliary/scanner/snmp/snmp_enum` reimplementation (@b461f08 = tag 6.4.0, 43 source-cited `fidelity` entries) sends 21 SNMPv1 `public` GetRequests and walks 9 tables to their end with multi-column GetNext, vs an NMS polling with SNMPv2c and its own community and a hard negative polling with SNMPv1 `public`; net-snmp snmpget client (from the US26 batch-3 G4 snmp lab) |
| `benign-noise` | win-keepalive, tls-retry-reset, browser-cdn-burst, dns, rdp, smb, internet-scan, tls-retry-reset-nat, dns-cdn, rdp-tls, tls-nosni, http-exe-download | the shared benign scenario library: a HOME_NET workstation (`generator`), three internet sources (`internet-1`..`internet-3`) and five home devices (`home-1`..`home-5`) behind a NAT router (`router`) against one victim whose DNS, SMB and RDP responders run as a sidecar in its network namespace; the real-tool modes swap the responders for a `servers` sidecar (BIND, xrdp, an nginx TLS appliance UI) and drive dig, rdesktop and curl from the workstation; services are gated per mode by compose `profiles:`; every knob default cited in `mechanism.md` |

## Adapting a template

1. Victim: the server image the mission names, pinned to a version tag (or a digest). Mount its config read-only from the lab directory.
2. Generator: the smallest client that produces the traffic. Standard library on `python:3.12-slim` when possible; otherwise a `build:` directory whose Dockerfile installs pinned packages (the build has network access, the running lab does not).
3. Modes: one `MODE` value per trace (the trace name without `.pcap`); the same server for every trace. An unknown mode must make the generator exit non-zero, never fall back to another mode's traffic.
4. Capture filter: the protocol's traffic in both directions and the replies it causes, and nothing else. A port filter alone drops replies a detector or reader needs: add `icmp` (or `icmp6`) for UDP or IP-level traffic (port unreachable, fragmentation errors), and the data connections when the mission is about them (FTP active/passive). Write an expectation for the replies, so a filter that drops them fails.
5. `expect.json`: written from the mission before the first run (`references/mission.md`).
6. `mechanism.md`: the template's explanation of the attack: who is who, a sequence diagram of the exchange, one diagram per trace, and references. Rewrite it, diagrams included, when the attack, server or variant changes (`references/mission.md` → *Mechanism*, *Mermaid diagrams*).
7. Template leftovers: remove comments, config directives, modes and payload files that serve the template's attack and not this mission (e.g. brute-force delay settings in a lab that now does a bounce scan).

## Source-built tool images

When the tool has no distro package, keep the existing `build:` pattern — the build may download, the running lab still has no network — but make the upstream source part of the image's provenance:

- pin the base image by digest (`FROM image:tag@sha256:…`);
- fetch the source as a pinned archive with `ADD --checksum=sha256:<hash> <url> /src/`; do not hide the fetch in `RUN git clone`, `curl` or `wget` without a checksum;
- label the exact upstream revision and repository when they are known: `LABEL org.opencontainers.image.revision=<commit>` and `org.opencontainers.image.source=<url>`;
- note the tool's licence in the Dockerfile or `mechanism.md` when redistribution conditions matter.

```dockerfile
FROM debian:12-slim@sha256:<base-digest>
ADD --checksum=sha256:<archive-hash> https://github.com/<org>/<tool>/archive/<commit>.tar.gz /src/
LABEL org.opencontainers.image.revision="<commit>" \
      org.opencontainers.image.source="https://github.com/<org>/<tool>"
```

`cyberlab check` warns when a remote `ADD` has no `--checksum`, and when a `RUN` fetches source while the Dockerfile pins no checksum. At generation the trace's provenance records those URLs, checksums and labels for each built service, and the trace document lists them under *How it was generated*.

## Version-pinned tool images (era-matched traces)

A benchmark dataset is often years old, and tools change their wire format over time, so a rule tuned on today's traffic can miss the form the dataset carries (`references/mission.md` → *Version-pinned tools (era-matched traces)*). When the mission's `Tool version:` / `Era:` lines name a dated tool, pin the image to that version:

- base it on the language/runtime image of that era, pinned by digest (`FROM ruby:2.4.1-slim@sha256:…` for a 2017 Ruby tool);
- fetch the tool from the tagged source by checksum (`ADD --checksum=sha256:… https://github.com/<org>/<tool>/archive/<commit>.tar.gz /src/`), and label `org.opencontainers.image.version=<tag>` beside `revision` and `source`;
- the pin is what makes the image reproducible (the digest is recorded in the trace's provenance). A 2017 toolchain that no longer compiles on a modern multi-arch host is attested from the pinned source rather than built from it, and the limit is stated in `mechanism.md` and the hand-off — never worked around by un-pinning.

Reproduce only the era's wire-format **marker** (the bytes a detector keys on), never a working exploit or payload (`references/safety.md` rule 2). `metasploit-stage-4x` is the reference: the `victim` is the pinned Metasploit 4.15.0 handler, the `generator` is a stage-reading stub that never executes what it reads, and `expect.json` asserts the plain-source Python stage (the 2017 marker) and the length-prefix framing. The trace's `Tool version:`/`Era:` flow into provenance (`tool_version`, `era`) and the trace document.

## Windows-only tool images (Wine/Mono) — reference pattern

> **This pattern is an UNVERIFIED REFERENCE. It is not exercised by any lab that ships today, and it
> runs NONE of the attack tools issue #54 names.** HOIC is closed-source RealBasic with no auditable
> source to build from; LOIC's only unattended interface is its HIVEMIND IRC C2, which is out of scope
> (`references/safety.md`); the Ares keylogger/RAT is out of scope. The `loic` and `hoic` labs shipped
> here are **clean-room Python reimplementations** of each tool's documented wire behaviour (the
> `mirai-telnet` precedent), **not** demonstrations of the Wine/Mono path below — their generators are
> ordinary `python:3.12-slim` containers and exercise no Wine, Mono, Xvfb or headless GUI.

Some Windows-only tools have no Linux build but **do** have auditable, buildable source. For a
*future* such tool, a lab could run it headless in a Linux container under Wine (a Win32 tool) or Mono
(a .NET tool), driving a GUI with a virtual X server (Xvfb). The generator image follows
*Source-built tool images* above, with three additions:

- **Build from auditable source — never pin or execute an untrusted prebuilt binary.** A `.exe`
  downloaded from a release page is not auditable and Docker is not a VM boundary
  (`references/safety.md`): fetch the tool's **source** by `ADD --checksum=sha256:…` and compile it in
  the image, exactly as for a native source build. A tool that ships only a closed binary does **not**
  qualify for this pattern.
- **Pin the base by digest and declare the emulation layer.** `FROM …@sha256:…`, then install Wine (or
  Mono) and Xvfb from pinned distro packages; the build has network, the running lab does not.
- **Declare the platform and state the caveat honestly.** Wine runs x86/x64 Windows code, so set
  `platform: linux/amd64`; on an arm64 host this runs under emulation (QEMU), which is slow and whose
  fidelity is **unverified** — state that limit in `mechanism.md` and the hand-off, never work around it
  by un-pinning or by substituting a prebuilt binary.

```dockerfile
# REFERENCE ONLY — unverified; no shipped lab uses this. Build from auditable SOURCE, never a binary.
FROM debian:12-slim@sha256:<base-digest>
RUN apt-get update && apt-get install -y --no-install-recommends \
    wine xvfb winbind ca-certificates && rm -rf /var/lib/apt/lists/*
ADD --checksum=sha256:<archive-hash> https://github.com/<org>/<tool>/archive/<commit>.tar.gz /src/
# ... compile the tool from /src with its toolchain, then run headless:
#   xvfb-run -a wine /build/<tool>.exe <args>
LABEL org.opencontainers.image.revision="<commit>" \
      org.opencontainers.image.source="https://github.com/<org>/<tool>"
```

A real-tool lab built this way would be marked **real** in provenance the same way the pinned-source
tools are — `tool_version`/`era` from the brief, the source archive's checksum and OCI labels recorded
per built service (`references/mission.md` → *Version-pinned tools*, *Real-tool labs*) — in contrast to
the `loic`/`hoic` reimplementations, whose generator is pinned **only** by its base-image digest and
records no real-tool source archive, exactly as `mirai-telnet` does.

## Fake-WAN addresses

For a rule keyed on IP addresses (an IoC list, a known C2 or scanner host), the generator can hold a fixed address instead of the one Docker picks, so the capture is a real session from that address. Real IoC addresses are public, and a lab never uses them: Docker's internal network drops only traffic to addresses *outside* the lab subnet, so a public lab subnet would let a container reach the real hosts of that subnet that no lab service holds (`references/safety.md`). The policy accepts only the RFC 5737 documentation ranges, which no one routes: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`.

```yaml
networks:
  lab:
    driver: bridge
    internal: true
    driver_opts: { com.docker.network.bridge.inhibit_ipv4: "true" }
    ipam: { config: [ { subnet: 203.0.113.0/24 } ] }      # one subnet inside a TEST-NET range
services:
  victim:
    networks: { lab: { ipv4_address: 203.0.113.10 } }
  generator:
    networks: { lab: { ipv4_address: 203.0.113.32 } }    # stands in for IoC 66.179.31.32
```

- One network, one subnet, inside one TEST-NET range (a `/24` or narrower); `ipam` holds `config` with `subnet` and optionally `gateway` / `ip_range` inside it, and an optional `driver: default`; nothing else. The victim and every pinned service are on that network, because capture listens on the victim's `eth0`. A NAT topology is the exception: two networks, each with its own subnet, and only the gateway on both ([NAT and firewall topologies](#nat-and-firewall-topologies)).
- Pinned `ipv4_address` values sit inside the subnet and are not its network or broadcast address. With `inhibit_ipv4` Docker reserves no gateway, so `.1` can be pinned too.
- Keep the last octet of the IoC (`66.179.31.32` → `203.0.113.32`) where it fits, and record each mapping on the brief's `Stand-ins:` line (`references/mission.md`): the trace document shows it, and the consumer substitutes the stand-in for the IoC (a rule variable, or a copy of the rule) when it replays the trace. Several IoC addresses get several stand-ins in the same subnet.
- The trace document marks pinned addresses as fixed in `docker-compose.yml`; the provenance records them per service (`ipv4_address`).
- The trace shows the stand-in, never the IoC itself: say so under Uncertainty in the hand-off. It is still a lab capture (real timing, framing and session), which a crafted trace cannot be.

## Adding a trace

In a lab that already holds traces (a continued mission):

1. Pick a new trace name, e.g. `attack-slow.pcap`; its mode is `attack-slow`.
2. Add the mode to the generator (each trace's document records the sha256 of every lab file at generation, and marks a file changed later): a new branch in the client (`ftp-bruteforce`, `port-scan`, `h2c-rapid-reset`, `protocol-capture/gen.sh`), or a new `payloads/attack-slow.jsonl` (`http-payloads`). Leave the existing branches as they are, so earlier traces can still be regenerated identically.
3. Change the victim, its config or the capture filter only if every existing trace is still served by the change; otherwise the new need is a different task (a new lab). Say in the hand-off which change was made after which trace.
4. Add the trace's entry to `expect.json`, then `cyberlab check <lab>` (it checks every mode) and `cyberlab run <lab> attack-slow`.

## Attaching benign scenarios

The `benign-noise` template is the default benign set every attack mission attaches (`references/mission.md` → *Benign scenario library*). It is its own lab, shared by the missions that use it:

1. `cyberlab new <dir> --from benign-noise`, then `cyberlab check <dir>` and `cyberlab run <dir> <mode>` for each mode: `win-keepalive`, `tls-retry-reset`, `browser-cdn-burst`, `dns`, `rdp`, `smb`, `internet-scan`, `tls-retry-reset-nat`, `dns-cdn`, `rdp-tls`, `tls-nosni`, `http-exe-download`. `win-keepalive` takes about 80 s (45 s of idle time, then nginx's 65 s keep-alive timeout) and `dns-cdn` about 65 s (two lookups one 60 s TTL apart); the others take seconds once the images are built.
2. Hand each attached scenario to the consumer by path: `<dir>/out/<scenario>.pcap` with its `<scenario>.provenance.json`, and `<dir>/out/verify.json`. Do not copy the traces into the attack lab.
3. The addresses are pinned: HOME_NET is `198.51.100.160/28` (victim `.162`, workstation `.163`) and the internet sources hold `.177`-`.179` in `198.51.100.176/28`; the home NAT router holds `.180` on the lab side and `.225` on the home LAN `198.51.100.224/28`, where the home devices hold `.226`-`.230`. The router starts in the eight first-pass modes and needs `net.ipv4.ip_forward=1` from Docker's host; the four real-tool modes start only the victim, the capture, the generator and (except `http-exe-download`) the `servers` sidecar. A rule that uses `HOME_NET`/`EXTERNAL_NET` is replayed with `HOME_NET` set to `198.51.100.160/28`. `expect.json` filters on these addresses, so the subnet is fixed: run one `benign-noise` lab at a time.

Two patterns the template shows: a **responder sidecar** (`network_mode: "service:victim"`) adds servers on the victim's own address without a built image, so the capture sees them; and a raw-socket client (`cap_add: [NET_RAW]`) adds the one-byte Windows keep-alive the Linux kernel does not send, copying the connection's own sequence numbers and options. Its knobs are pinned to cited sources in `mechanism.md`'s knob table; change a default only with a new source, and update `expect.json` to match.

## NAT and firewall topologies

Many datasets are captured behind a NAT gateway or firewall, so every outside client shows up as the gateway's inside address and per-source thresholds see the attacker and the benign users as one host. The `nat-gateway` template reproduces this:

- **Two networks, one gateway.** `outside` (`198.51.100.192/27`) holds the sources and the `generator`; `inside` (`198.51.100.64/27`) holds the victim. Only `router` joins both, with `cap_add: [NET_ADMIN]`. Every service on a network pins its address. The capture shares the victim's namespace, so the trace shows the inside view.
- **Every frame stays in its own bridge's subnet.** Docker's internal network drops a frame whose destination is outside the bridge's subnet, so plain routing between the two networks does not work. Sources address the gateway's outside addresses, and the gateway DNATs them inward: the port-forward `198.51.100.193:80` → victim, and one scan alias per inside host. SNAT always rewrites the source, because an outside source address would be dropped on the inside bridge. The twin that keeps one address per source is therefore one-to-one SNAT (each source → its own inside address, held by the gateway), not "SNAT off".
- **Fail closed.** `router.sh` sets the FORWARD policy to DROP, allows only DNATed connections and their replies, and adds no route. It exits non-zero before installing any rule when `net.ipv4.ip_forward` is not 1, so the service never becomes healthy and the run fails. A container cannot set the flag and compose `sysctls` are not allowed: containers inherit it from Docker's host, which sets it.
- **Inside hosts.** The `inside-hosts` sidecar (`network_mode: "service:victim"`, `NET_ADMIN`) adds `INSIDE_HOSTS` addresses (default 20) to the victim's interface, so a scan through the aliases meets 20 hosts that answer. `INSIDE_HOSTS` maxes at 20 with the fixed inside `/27` layout: the victim (`.66`) plus 20 hosts (`.67`-`.86`) make 21 inside hosts before the SNAT pool at `.87`, and `router.sh` rejects a larger value. To grow it, widen the inside subnet (and move `SNAT_POOL_FIRST` past the new hosts), keep the matching scan aliases free in the outside subnet, and update the addresses in `docker-compose.yml` and the thresholds in `expect.json`.
- **Provenance.** The router's environment holds every address and the mode list; `trace_doc.py` reads it into the trace's `nat` block (gateway addresses, SNAT kind, port-forwards, inside hosts, and each sending source's original and translated address), and the trace document's *Who is who* adds an *Address translation* table.
- **Knobs.** `INSIDE_HOSTS`, `ATTEMPTS`, `PACE` and `USER_REQUESTS` are env knobs; `expect.json` is pinned to their defaults, so update it when you change one (the template's `mechanism.md` lists which values follow which knob). The subnets are fixed: run one `nat-gateway` lab at a time.

## Private-to-outside addressing

A lab whose two ends sit in one TEST-NET subnet cannot test a rule written on HOME_NET/EXTERNAL_NET or on "RFC 1918 source to a non-RFC 1918 destination". The mission option `addressing: private-to-outside` applies the technique of US26 batch 2's forced-auth `wan-*` modes: the policy pins only TEST-NET subnets, so the client takes an RFC 1918 address at run time as a /32 alias on its lab interface, with an on-link /32 route to the outside server that uses the alias as source, and the server, which keeps its fake-WAN TEST-NET address, adds an on-link /32 route back to the alias. The packets then go private → outside on the same isolated bridge.

1. `cyberlab new <dir> --from <template> --addressing private-to-outside` copies `private-alias.sh` into the lab and adds the line `- Addressing: private-to-outside` to an existing `mission.md`.
2. In `docker-compose.yml`, give the client and the server `cap_add: [NET_ADMIN]`, an image with iproute2, and the mount `./private-alias.sh:/lab/private-alias.sh:ro`. Start the client with `sh /lab/private-alias.sh alias 10.20.0.32 <server-ip> -- <command>` and the server with `sh /lab/private-alias.sh route 10.20.0.32 -- <command>`. The script refuses an alias outside RFC 1918 and a peer outside the TEST-NET and RFC 1918 ranges before changing anything.
3. In `expect.json`, check the direction (`ip.src == 10.20.0.32 && ip.dst == <server-ip>`, `min` ≥ 1) and that no TCP uses the client's pinned TEST-NET address: provenance and the trace document still name the pinned address, while the packets carry the alias. Record the alias on the brief's `Stand-ins:` line.

It worked on the DGX (no `br_netfilter` filtering on the bridge); a Docker host whose bridge filters off-subnet frames drops the session, which the direction expectation then shows.

## Isolation policy

`cyberlab check` (and `run`, before starting) refuses a lab containing a symlink, then resolves the compose file with `MODE`/`PCAP` set to each mode of `expect.json` and checks it against an **allowlist**; any key or value not listed fails:

- top level: `name` (`cyberlab-*`), `services`, `networks`, `volumes`;
- networks: `driver: bridge`, `internal: true`, `driver_opts` exactly `com.docker.network.bridge.inhibit_ipv4: "true"` (no host address on the bridge: see `references/safety.md`), the default name, no external network, and `ipam` either absent or one fake-WAN subnet inside a TEST-NET range ([Fake-WAN addresses](#fake-wan-addresses)); a pinned `ipv4_address` must be a host address of its network's subnet;
- services: `image`, `build` (context inside the lab; `dockerfile`, `args`, `target` only), `command`, `entrypoint`, `environment`, `working_dir`, `user`, `depends_on`, `healthcheck`, `labels`, `hostname`, `expose`, `tmpfs`, `read_only`, `init`, `stop_grace_period`, `stop_signal`, `platform`, `pull_policy`, `stdin_open`, `tty`, `cap_add` (NET_RAW/NET_ADMIN), `cap_drop`, `networks` (declared ones), `network_mode` (`service:<lab service>` or `none`), `volumes` (bind inside the lab, declared lab volumes, tmpfs; never an engine socket), `restart: "no"`, `profiles` (the modes a service runs in: `run` and `check` set `COMPOSE_PROFILES=<mode>`, so a service with `profiles: [a, b]` starts only in modes `a` and `b`, a service without `profiles` in every mode; a `depends_on` entry on a mode-gated service takes `required: false`; `down` removes every profile's containers);
- runner contract: `generator` and `capture` exist; `capture` uses the tools image, runs `tcpdump … -w /cap/<trace>`, shares a lab service's network namespace and mounts nothing — so only tcpdump can produce the trace that `run` copies out.

It warns (does not fail) on an image without a pinned tag. While running, `run` also checks every lab network is internal with `inhibit_ipv4`, every network each container joins is internal, and that no container publishes ports, is privileged or uses the host network.

## Failures seen before

| Symptom | Cause | Fix |
|---|---|---|
| Empty or tiny trace | capture stopped right after the generator, or the generator ran before tcpdump | keep the healthcheck + `depends_on: service_healthy`, the generator's initial sleep; `run` adds the 2 s grace |
| Generator exits non-zero with DNS/pip errors | `pip install` at run time on the internal network | use the standard library, or install in a built image |
| Protocol fields missing in the trace | TLS (443, FTPS, HTTPS) | use the cleartext variant of the protocol; a TLS lab is allowed only for the narrow record-layer exception in `references/safety.md` rule 5 (pinned TLS version, every expectation on cleartext TCP/record-header/pre-encryption handshake fields, `Traces:` names which) |
| Window/rate expectations fail on crafted traces | crafted timing is compressed | use a lab with the real server |
| `the capture dropped N packet(s)` | a burst outran tcpdump (seen when it wrote through a bind mount on Docker Desktop) | write to `/cap` inside the capture container as the templates do, raise `-B`, or pace the generator; never keep an incomplete trace |
| Lab left running after an interruption | the run was killed | `cyberlab down <lab>`, or `cyberlab nuke` |
| `ipam subnet … is outside the TEST-NET ranges` | the lab pins a real (public or private) subnet, e.g. the IoC's own /24 | use a TEST-NET stand-in and record it on the `Stand-ins:` line ([Fake-WAN addresses](#fake-wan-addresses)) |
| `router: net.ipv4.ip_forward is 0` and `up` fails on the router's healthcheck (`nat-gateway`) | the containers do not inherit `ip_forward = 1` from the host | run on a Docker host that forwards (Docker sets it when it starts); never add `sysctls:` (the policy rejects them) |
| A NAT lab's client gets no answer from an inside address | Docker's internal network drops a frame whose destination is outside the bridge's subnet | send to the gateway's outside address and let it DNAT ([NAT and firewall topologies](#nat-and-firewall-topologies)) |
| `Pool overlaps with other one on this address space` at `up` | another network on the host (often a leftover lab) already uses that TEST-NET subnet | `cyberlab status`, then `cyberlab down` the other lab, or pick another TEST-NET range |
| An IGMP report appears in one capture and not the next | the Docker bridge's own start-up IGMP report (source 0.0.0.0) races tcpdump, and other containers' IGMP is not forwarded to the victim | never claim IGMP in a lab capture; allow it (`max`, no `min`) or exclude `ip.src == 0.0.0.0` from "nothing else" checks |
| A derived trace no longer matches after its source was recaptured | a `--script` craft reads another trace in `out/` | regenerate the source first, then the derived traces; `doc` warns when a source trace changed |
