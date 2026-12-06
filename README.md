<p align="center">
  <img src="assets/logo/logo-badge.svg" alt="cyberLab" width="276">
</p>

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
![Docker](https://img.shields.io/badge/requires-Docker_Compose_v2-2496ED)
![Agent skill](https://img.shields.io/badge/agent_skill-cyberlab-555)

# Verified attack and protocol traces from throwaway Docker labs

Tell your agent what a trace must show. **cyberlab** builds the smallest isolated Docker lab for that one job, captures the traffic, tears the lab down and checks the pcap with tshark before handing it back.

## Send this to your agent

Paste it into Claude Code, Codex, Cursor or any agent that runs shell commands, on a machine with Docker (Compose v2) and Node.js:

```text
Install the cyberlab skill if you don't have it yet:
  npx skills add https://github.com/montimage-projects/cyberlab --skill cyberlab -g -y
Then use it (if it is not loaded yet, read ~/.agents/skills/cyberlab/SKILL.md and follow it)
to generate attack.pcap and benign.pcap for a Suricata FTP brute-force rule:
the attack has at least 5 failed logins from one client within 60 seconds,
the benign trace has one successful login. Store the lab in ./labs/ftp-bruteforce.
```

The agent maps the attack to its standards (CWE-307, CAPEC-49, ATT&CK T1110.001, each checked at its source), builds a ProFTPD lab that follows CAPEC-49's method, captures both traces, checks that the attack really holds 5+ failed logins in 60 seconds and the benign trace holds one login, then reports who attacked whom and what was checked. For another attack or protocol: [Write your own prompt](#write-your-own-prompt).

## Quick start

You need Docker with Compose v2, and Node.js for `npx`.

**1. Install the skill** (`-g -y` installs it globally for every agent it detects without asking; drop them to choose the agent and scope. The paths below assume Claude Code, global):

```bash
npx skills add https://github.com/montimage-projects/cyberlab --skill cyberlab -g -y
```

**2. Check the host and build the tools image** (once):

```bash
~/.claude/skills/cyberlab/scripts/cyberlab doctor
~/.claude/skills/cyberlab/scripts/cyberlab build
```

**3. Ask your agent for traces** with [the prompt above](#send-this-to-your-agent) or [your own](#write-your-own-prompt), or the short slash form in Claude Code:

```text
/cyberlab traces for an FTP brute-force rule: 5+ failed logins, and a normal login as benign
```

**What you get back:** a lab directory where you choose: the agent asks, and defaults to the directory you invoked it from. Its `out/` holds the verified traces, e.g. `attack.pcap` and `benign.pcap`, each with a `.md` document and a `.provenance.json`, plus `verify.json`. Each document opens with who is who (the attacker's and the victim's IP addresses as captured), lists the attack's CVE, CWE, CAPEC and ATT&CK entries with links, and draws the exchange as Mermaid diagrams. The agent ends with a short report: who attacked whom, the traces, what was checked, and what is still uncertain.

**4. Replay the traces with your own detector**, e.g. `snort -r out/attack.pcap` or `suricata -r out/attack.pcap`. The rule should fire on `attack.pcap` and stay silent on `benign.pcap`.

Other installers (asm, manual copy) and tested platforms: [Installation options](#installation-options).

### Without an agent

The CLI runs the bundled templates on its own:

```bash
export PATH="$HOME/.claude/skills/cyberlab/scripts:$PATH"
cyberlab new ~/labs/ftp --from ftp-bruteforce   # copy a template (cyberlab templates lists them)
cyberlab run ~/labs/ftp attack                  # writes ~/labs/ftp/out/attack.pcap
cyberlab run ~/labs/ftp benign                  # writes ~/labs/ftp/out/benign.pcap
```

Each `run` checks the isolation policy, starts the lab, captures, tears it down and verifies the trace against the template's `expect.json`. It prints one `PASS`/`FAIL` line per check, then `RESULT PASS`, and writes the trace's document, `out/<mode>.md`. A template has no `mission.md`, so `doc` adds a `WARN doc` line saying the document has no description: the trace itself passed. The first run builds the template's images. `cyberlab status ~/labs/ftp` confirms nothing is left running and lists the images the run built; `cyberlab down ~/labs/ftp --images` removes them when you are done. All commands: [Usage and CLI reference](#usage-and-cli-reference).

## Write your own prompt

Fill in the brackets:

```text
Install the cyberlab skill if you don't have it yet:
  npx skills add https://github.com/montimage-projects/cyberlab --skill cyberlab -g -y
Then use it (if it is not loaded yet, read ~/.agents/skills/cyberlab/SKILL.md and follow it)
to generate <attack.pcap and benign.pcap | one capture.pcap>
showing <the attack or protocol, its variant, and the numbers that matter>,
for <what will replay it: a Snort/Suricata/mmt-security rule, a protocol parser...>.
Store the lab in <directory>.
```

The more exact the claim, the stronger the check: every count, time window and variant you name becomes a tshark expectation the trace must pass before you get it. The agent asks once for anything missing (protocol, variant, consumer, where to store the lab). With the skill installed, the request alone is enough:

**A denial-of-service trace**

```text
Use the cyberlab skill to generate an HTTP/2 Rapid Reset (CVE-2023-44487) attack.pcap with
at least 100 RST_STREAM frames over cleartext h2c, and a benign.pcap with the same number of
streams completed at a normal pace, for a Snort 3 rule.
```

**A protocol capture for a parser**

```text
Use the cyberlab skill to capture Redis RESP traffic on tcp/6379 into capture.pcap:
requests and replies in both directions, including at least one error reply. It feeds a parser test.
```

**A protocol with no runnable implementation**

```text
Use the cyberlab skill to craft a synthetic CoAP trace on udp/5684: a confirmable GET
and its 2.05 Content reply with the same message ID.
```

## Why cyberlab

| Without cyberlab | With cyberlab |
|---|---|
| Public pcaps rarely match your rule's threshold, window or protocol variant | Each trace is generated for one stated claim and checked against it |
| Running attack tools on your workstation can reach real hosts | Labs run on an internal Docker network with no route out and no host address |
| "This pcap shows a brute force" is an unchecked assumption | `expect.json` holds tshark filters with bounds; a trace that fails them is rejected |
| Nobody can tell how a trace was made six months later | Every trace ships its exact command, image digests, file hashes and reproduction steps |

No IDS, DPI or SIEM goes into the lab. The consumer replays the traces with its own tools.

## How it works

```mermaid
graph TD
    A["Preflight: docker + tools image, note the invocation directory"] --> B["Mission brief: one goal, traces, consumer; ask where to store the output"]
    B --> S["Standards: CVE, CWE, CAPEC, ATT&CK checked at their source; the documented method to follow"]
    S --> C["Smallest generator: lab or crafted, following that method"]
    C --> D["expect.json: what each trace must show"]
    D --> E["Build lab from template + policy check; mechanism.md with diagrams"]
    E --> F["run / craft: capture, record each service's address, teardown, verify"]
    F --> G["Trace documents: who is who first, then diagrams, checks, reproduction"]
    G --> H["Hand-off report: who, traces, lab, evidence, uncertainty"]
```

The agent follows these steps in [`skills/cyberlab/SKILL.md`](skills/cyberlab/SKILL.md) and ends with a hand-off report (Result, Who, Standards, Traces, Lab, Evidence, Uncertainty, Decision).

## Lab topology

Every template uses the same three services on one internal network. The checks run in separate containers that have no network at all.

```mermaid
flowchart TB
    AGENT["Agent + cyberlab CLI<br/>(host: Docker only)"]
    LAB[("Lab directory<br/>docker-compose.yml<br/>expect.json")]

    subgraph TOOLS1["tools-run: network none, cap-drop ALL"]
        POL["lab_policy.py<br/>isolation allowlist"]
    end

    subgraph NET["Lab network: internal bridge, inhibit_ipv4, no published ports"]
        GEN["generator<br/>attacker or client script<br/>reads MODE, exits 0"]
        subgraph NS["victim network namespace"]
            VIC["victim<br/>real server<br/>ProFTPD, nginx, Redis"]
            CAP["capture<br/>tcpdump sidecar<br/>mounts nothing"]
        end
    end

    PCAP[("out/MODE.pcap")]

    subgraph TOOLS2["tools-run: network none, cap-drop ALL"]
        VER["verify.py<br/>tshark expectations"]
        DOC["trace_doc.py<br/>provenance + document"]
    end

    REP[("out/<br/>verify.json<br/>MODE.provenance.json<br/>MODE.md")]
    CONS["Consumer, outside the lab<br/>IDS, DPI, parser tests"]

    LAB -- "compose file" --> POL
    POL -- "PASS" --> AGENT
    AGENT -- "compose up, MODE" --> GEN
    GEN == "attack or benign traffic" ==> VIC
    VIC == "replies" ==> GEN
    VIC -. "eth0, BPF filter" .-> CAP
    CAP -- "docker compose cp" --> PCAP
    LAB -- "expect.json" --> VER
    PCAP --> VER
    PCAP --> DOC
    VER --> REP
    DOC --> REP
    REP -- "after verify passes: replay the pcap" --> CONS
```

Thick arrows are packets on the lab network, the dotted arrow is the capture tap, thin arrows are files and control. The policy check runs before `compose up`; verification and documents run after teardown.

| Container | Role | Network | Image in the templates |
|---|---|---|---|
| `victim` | The real server under test | `lab` (internal) | ProFTPD (built from pinned Debian), `nginx:1.27`, `nginx:1.27-alpine`, `redis:7.4-alpine` |
| `generator` | Sends the attack or benign traffic for `MODE`, then exits | `lab` (internal) | `python:3.12-slim`, `redis:7.4-alpine`, or a built image |
| `capture` | tcpdump with a BPF filter, writes `/cap/<trace>.pcap`; the generator starts only once this file exists (healthcheck) | Shares the victim's namespace (`network_mode: service:victim`) | `cyberlab/tools:local` |
| tools-run | Policy check, verification, provenance, documents, crafted traces | `none`, `--cap-drop ALL` | `cyberlab/tools:local` |
| consumer | Your detector or parser, replaying `out/*.pcap` | Yours | e.g. [`examples/mmt-workbench`](examples/mmt-workbench/README.md) |

Crafted traces skip the lab network entirely: `cyberlab craft` runs `craft_pcap.py`, or your own `--script`, in a tools-run container that writes the pcap straight to `out/`.

## Features

| Feature | What you get |
|---|---|
| One lab per mission | Same task later adds traces to the same lab; `cyberlab labs` lists them |
| Minimal labs | One victim, one generator, one capture sidecar |
| Expectations first | Counts, time windows, distinct values and spacing checked before a trace counts |
| Isolation checked three times | Compose policy before start, running containers, and teardown |
| Crafted traces | Real Ethernet/IP/TCP/UDP headers around your payload, labelled synthetic |
| Stand-ins for IoC addresses | A rule keyed on known bad IP addresses gets a real lab capture: lab hosts hold fixed TEST-NET stand-ins, and each trace document maps them to the real addresses |
| Standards | An attack's CVE, CWE, CAPEC and MITRE ATT&CK entries are extracted from the request, derived through the catalogues' cross-links and checked at their official source; they give the lab a documented method to follow, and every trace document lists them with links |
| Attack mechanism | `mechanism.md` per lab: who is who, sequence diagrams, checked links to CVE, CWE, CAPEC, ATT&CK and RFC |
| Who is who | Each trace document opens with the attacker, the victim and every other address, recorded from Docker while the lab ran |
| Diagrams first | Mermaid diagrams of each trace: hosts, the exchange, traffic over time, protocol mix |
| Output where you work | The agent asks where to store the lab; the default is the directory you invoked it from |
| Provenance and reproduction | `<trace>.provenance.json` and `<trace>.md` for every trace |
| Cleanup with confirmation | `cyberlab status` lists the images a lab built; `down <lab> --images` removes them, and the agent asks before it does |
| Host needs only Docker | tcpdump, tshark and Python run in the tools image |

## Templates

`cyberlab templates` lists all 17; this table shows a selection with their reference runs.

| Template | Modes | Result on the reference run |
|---|---|---|
| `ftp-bruteforce` | attack, benign | 8 × `530` replies vs one `230` login (ProFTPD, real server delay) |
| `h2c-rapid-reset` | attack, benign | 100 RST_STREAM frames in ~47 packets vs 100 paced streams (nginx h2c) |
| `http-payloads` | attack, benign | Log4Shell, SQLi, traversal, XXE, Shellshock strings vs normal requests (nginx) |
| `port-scan` | attack, benign | 1,024 SYNs / 1,023 RSTs vs 5 HTTP requests |
| `protocol-capture` | capture | Redis RESP requests and replies, both directions, with an error reply |
| `nat-gateway` | attack, benign, attack-one-to-one, attack-scan | behind a NAT gateway: 60 × `401` brute-force logins and 18 user requests from 2 attackers and 3 users all arrive from one inside address; the one-to-one twin keeps 5 sources; a scan reaches 20 inside hosts (100 SYNs) from that one address |
| `benign-noise` | win-keepalive, tls-retry-reset, browser-cdn-burst, dns, rdp, smb, internet-scan, tls-retry-reset-nat, dns-cdn, rdp-tls, tls-nosni, http-exe-download | the shared benign scenario library: 6 one-byte keep-alives each ACKed, 18 SYN → RST/ACK on a closed :443, 71 GETs over 6 connections, 10 DNS answers, 3 RDP and 3 SMB IPC$ sessions, 9 scan probes from internet sources, 90 SYN → RST/ACK on :443 from 5 home devices behind one NAT address, CDN-style answers of 8 rotating 60 s A records (BIND), RDP over TLS with no SNI and a certificate without SAN (xrdp + rdesktop), SNI-less TLS 1.2 to an appliance UI, and two plain-HTTP executable downloads (inert MZ stubs) |
| `dns` | dns-fastflux, dns-benign | BIND 9 fast flux: 15 answers of 5 A records with TTL 30 rotating every 2 s, vs normal-TTL lookups (from US26 batch 3) |
| `c2-http` | faketls, tls-benign, sandcat, sandcat-benign, covenant, msf-http, regsvr32, http-benign, xmrig, xmrig-benign | C2 reimplementation pack with source-cited fidelity entries: FakeTLS, Caldera Sandcat HTTP beacon, Covenant GruntHTTP, Metasploit reverse_http stager (URI checksum), regsvr32 .sct fetch and XMRig Stratum, each with a same-protocol benign mode (from US26 batch 3) |
| `smtp-delivery` | internal-phish, phish-attachment, email-enum, email-bomb, benign-mail | SMTP against a real Postfix server: a spear-phishing link, an inert macro-doc attachment, 10 RCPT-TO recipient probes read through the 250/550 oracle (a Metasploit `smtp_enum` reimplementation with source-cited fidelity), a 100-message flood, vs one benign mail (from US26 batch 3) |
| `http-delivery` | driveby-html-compiler, driveby-exe-download, webshell, phish-link-download, benign-browse | HTTP against a real Apache server: an HTA drive-by page, an inert executable download, an inert cmd= web shell and a double-extension phishing-link payload (documented-behaviour technique reproductions) vs benign browsing (from US26 batch 3) |
| `ftp` | ftp-c2-download, ftp-lateral-upload, ftp-lateral-download, ftp-benign | FTP tool transfer with tnftp: an inert .exe fetched from a Metasploit FTP server reimplementation (source-cited fidelity: banner, any-login, 500 replies, LIST format, one reused passive port), pushed to and pulled from a real vsftpd 3.0.5 host, vs normal file use (from US26 batch 3) |
| `tftp` | tftp-os-image, tftp-os-upload, tftp-config | TFTP boot image from a rogue tftpd-hpa server: an inert IOS image read (97 DATA blocks) and overwritten (WRQ, 33 blocks), vs a netascii config fetch; real tftp-hpa client and server (from US26 batch 3) |
| `snmp` | snmp-enum, snmp-nms, snmp-nms-public | SNMP MIB dump of a net-snmp agent by a Metasploit `snmp_enum` reimplementation (source-cited fidelity: SNMPv1 public, sysName.0 first, multi-column GetNext walks to the end), vs NMS polling with v2c and with v1 public (from US26 batch 3) |
| `samba-ad` | dcsync, psexec, qwinsta, trust-discovery, share-removal, smb-collection, smb-collection-benign, winreg-modify, winreg-query, dcshadow, gpo-discovery, benign | real Samba 4.19.5 AD DC vs an impacket 0.12.0 client: DCSync (DRSUAPI opnum 3), PsExec/SVCCTL service create, TSTS qwinsta, LDAP trust/GPO discovery, SMB collection, WINREG SetValue (opnum 22) and DCShadow (DRSUAPI ReplicaAdd opnum 5, source-cited fidelity), plus benign domain activity; the client request is the marker (from US26 batch 2+3) |

## Safety

| When | What is checked |
|---|---|
| Before start | Allowlist on the resolved compose file: internal networks whose bridge gives the host no address, a custom subnet only inside a TEST-NET range, no published ports, no privileged or host namespaces, capabilities limited to NET_RAW/NET_ADMIN, no engine socket, bind mounts inside the lab, no restart policies, a capture that only tcpdump can write |
| While running | Networks internal, no ports, not privileged |
| After teardown | No container or network left (built images stay until `down <lab> --images`) |

Escape tests from inside a lab (public IPs, DNS, `host.docker.internal`, every TCP port the host listens on) were all blocked on macOS (Docker Desktop, arm64) and Ubuntu 24.04 (Docker Engine, arm64). On Linux, `internal: true` alone still let a lab reach the host's own services through the bridge gateway; the required `com.docker.network.bridge.inhibit_ipv4` option closes that. Isolation is Docker-level, not a VM: see [`references/safety.md`](skills/cyberlab/references/safety.md).

## Tested with a real detector

On 2026-11-17, an mmt-security FTP brute-force rule gave **5 alerts** on a cyberlab `ftp-bruteforce` attack trace and **0** on the benign trace, replayed in [`examples/mmt-workbench`](examples/mmt-workbench/README.md).

---

<details>
<summary><strong>Features in detail</strong></summary>

An agent skill that sets up the **smallest isolated lab for one mission** and hands back trace files proven to show what was asked: an attack/benign pcap pair for a detection rule, or a capture of a protocol for a parser.

You (or a calling agent) say what the lab is for. The skill writes a one-goal mission brief, picks the smallest generator (a real-server Docker lab, or a crafted synthetic trace), writes what each trace must show as tshark expectations, runs the lab, tears it down and verifies the traces. No IDS, DPI or SIEM goes into the lab: the consumer replays the traces with its own tools.

- **One mission, one task:** one lab directory per task (one protocol or attack, for one consumer), holding as many traces as the task needs. Come back later for another variant, threshold or error case and the skill adds traces to the same lab (`cyberlab labs` lists them); an unrelated task gets its own lab.
- **Minimal labs:** one victim, one generator and one capture sidecar on an internal Docker network.
- **Expectations first:** `expect.json` holds tshark filters with bounds per trace: frame or message counts, the most matches in a time window (`window`), distinct field values (`distinct`) and spacing (`gap_min`/`gap_max`), so every claim in the brief, rule thresholds included, is checked. `run` and `craft` refuse a trace that has no expectation, and a trace is done only when its expectations pass.
- **Isolation checked three times:** an allowlist policy on the compose file before start, the running containers and networks, and the teardown (see [Safety](#safety)).
- **Crafted traces when no implementation exists:** payloads behind real Ethernet/IP/TCP/UDP headers, written with no network and labelled synthetic.
- **Stand-ins for IoC addresses:** for a rule keyed on known bad IP addresses, a lab can declare one subnet inside a TEST-NET range (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and pin a stand-in address for each IoC, so the trace is a real lab capture instead of a crafted one. The brief's `Stand-ins:` line maps each stand-in to its IoC and the trace document shows it; the policy rejects any other subnet ([*Fake-WAN addresses*](skills/cyberlab/references/lab-authoring.md#fake-wan-addresses)).
- **Standards and a documented method:** for an attack, the brief's `Standards:` line holds its CVE, CWE, CAPEC and MITRE ATT&CK entries: the IDs the request (or the rule) names, plus the ones derived through the catalogues' own cross-links (NVD → CWE → CAPEC → ATT&CK), each checked at its official source and written with its official name. The `Method:` line names the documented source the generator follows (a CAPEC execution flow, a CVE advisory), and a CVE pins the victim to an affected version. Every trace document shows them in a `## Standards` section with links ([`references/standards.md`](skills/cyberlab/references/standards.md)).
- **Attack mechanism:** each lab has a `mechanism.md` that opens with who is who (attacker, victim, any other host), then shows how the attack (or protocol) works and what each trace holds as Mermaid sequence diagrams with short text, and links to the CVE, RFC, MITRE ATT&CK or vendor write-up. Every template ships one.
- **Who is who, with addresses:** `cyberlab run` records the address Docker gave each lab service while the lab runs, so each trace document can say which IP address is the attacker and which the victim before any detail. Crafted traces name their addresses in `mechanism.md`.
- **Provenance and reproduction:** each trace gets an `out/<trace>.provenance.json` (origin, frames, sha256, the exact command, images with registry digests, the service addresses, the sha256 of every lab file) and an `out/<trace>.md` that shows who is who, the exchange as diagrams, how the attack works, how it was generated and how someone else reproduces it.
- **Output where you work:** the agent asks where to store the lab and its traces; with no answer (or when another skill calls it) the lab goes in the directory it was invoked from.
- **Cleanup with confirmation:** `cyberlab status` lists the images built for a lab next to its containers, networks and volumes; `cyberlab down <lab> --images` (or `cyberlab nuke --images` for every lab) removes them, never pulled images or the tools image. The agent shows them at the end of a mission and removes them only after you say yes; a calling skill with nobody to ask keeps them and names them in its report.
- **Host needs only Docker:** every check runs in a small tools image (tcpdump, tshark, Python).

</details>

<a name="installation-options"></a>

<details>
<summary><strong>Installation options</strong></summary>

The host needs only Docker with Compose v2. Validated on macOS (arm64, Docker Desktop) and Ubuntu 24.04 (arm64, Docker Engine); Windows has not been run.

npx (Vercel skills CLI):

```bash
npx skills add https://github.com/montimage-projects/cyberlab --skill cyberlab
```

asm (agent-skill-manager, `npm install -g agent-skill-manager`):

```bash
asm install github:montimage-projects/cyberlab --path skills/cyberlab -p claude -s global
```

By hand, copy `skills/cyberlab/` into your agent's skills directory:

```bash
git clone https://github.com/montimage-projects/cyberlab.git && cp -R cyberlab/skills/cyberlab ~/.claude/skills/
```

Both installers ask which agent and scope to use when you leave those out. The commands in this README assume a global Claude Code install (`~/.claude/skills/cyberlab/`); adjust the path for another agent or a project install.

</details>

<a name="usage-and-cli-reference"></a>

<details>
<summary><strong>Usage and CLI reference</strong></summary>

From an agent, describe the mission in one sentence (as in [Quick start](#quick-start)), or from another skill: "use cyberlab to produce capture.pcap of `<protocol>` under `tcp:port=<n>` in `<dir>`". To continue a mission later, name its lab or the task ("add a slow brute-force trace to the FTP lab"): the skill adds traces under new names and leaves the earlier ones alone.

The CLI underneath (`skills/cyberlab/scripts/cyberlab --help`):

| Command | Does |
|---|---|
| `cyberlab doctor` / `build` | check docker, compose and the tools image / build the tools image |
| `cyberlab templates` / `new <dir> --from <t>` | list / copy a lab template |
| `cyberlab labs [dir]...` | list mission labs (goal, scope, traces) to find one to continue; default: the current directory and `~/.cache/cyberlab` (labs made before 1.3.0) |
| `cyberlab check <lab>` | isolation policy on the resolved compose file |
| `cyberlab run <lab> <mode>` | policy, up, runtime isolation check, generate, capture (fails on dropped packets), verified teardown, verify `out/<mode>.pcap` |
| `cyberlab craft <lab> <trace> -- <args>` | synthetic trace with no network, then verify |
| `cyberlab craft <lab> <trace> --script <file.py> [-- args]` | same, from your own generator script in the lab directory |
| `cyberlab verify <lab> [trace.pcap]...` | check traces against `expect.json` (and rewrite their documents) |
| `cyberlab doc <lab> [trace.pcap]...` | (re)write `out/<trace>.md`, the reproduction document, e.g. for traces made before documents existed; warns (`WARN doc`) when the brief has no `Standards:` line or `mechanism.md` leaves out one of its entries (a lab made before 1.5.0: add `Standards: <entries>` or `Standards: none — <why>` to its `mission.md`) |
| `cyberlab profile <lab> <profile>... \| --set rule-test [trace.pcap]...` | derive verified traces under capture profiles (`checksum-bad`, `pcapng`, `snaplen-N`, `ts-ns`, joined with `+`) into `out/profiles/<profile>/`, for running a rule as a benchmark dataset captured it; per-engine flags in `references/capture-profiles.md` |
| `cyberlab status [lab]` / `down <lab> [--images]` / `nuke [--images]` | list / stop one / remove every cyberlab lab; `--images` also removes the images built for the lab(s), never pulled images or the tools image (`status` is the dry run of both) |

Exit codes: `0` ok, `1` usage or environment error, `2` a policy, lab or expectation check failed.

A crafted trace, for a protocol with no runnable implementation (from [`references/crafted.md`](skills/cyberlab/references/crafted.md)):

```bash
cyberlab craft <lab> capture.pcap -- --parent udp:dport=5684 --payload "40 01 00 01" --payload "s:60 45 00 01"
cyberlab craft <lab> attack.pcap --script gen.py  # your own stdlib generator in the lab directory, writing to $OUT
```

When to use a `--script`, its contract (`$OUT`, standard library only, provenance written for you) and how to label the trace downstream: [*Crafted evidence traces*](skills/cyberlab/references/crafted.md#crafted-evidence-traces).

</details>

<details>
<summary><strong>Output: what a lab directory holds</strong></summary>

A lab directory holds `mission.md` (with a `## Log` of each request), `mechanism.md`, `expect.json`, the lab files and `out/`: the traces, one `<trace>.provenance.json` and one `<trace>.md` each, the generator log and `verify.json`.

`out/<trace>.provenance.json` records the origin, frames, sha256, the exact command, images with registry digests, the address of each lab service during the run (and its pinned `ipv4_address` in a fake-WAN lab), and the sha256 of every lab file.

`<trace>.md` is the trace's document, written from the brief, `mechanism.md`, the expectations, the verification result, the provenance and tshark summaries of the trace. It explains with Mermaid diagrams first and text second:

```mermaid
flowchart LR
    W["Who is who<br/>attacker and victim addresses"] --> S["Standards<br/>CVE, CWE, CAPEC, ATT&CK and the method"]
    S --> X["What it contains<br/>exchange, traffic, protocols"]
    X --> M["Mechanism<br/>from mechanism.md"]
    M --> C["What was checked"]
    C --> G["How it was generated"]
    G --> R["How to reproduce"]
```

- **Who is who:** every address in the trace with its role (attacker or client, victim or server, other), its MAC, lab service and image, and the frames it sent and received, as a table and a flowchart. Lab captures take the addresses Docker gave each service during the run, and say which ones a fake-WAN lab pins in `docker-compose.yml`; crafted traces take them from `craft_pcap.py` or a `Roles:` line in `mechanism.md`. When neither exists, the document only says which host spoke first, and `doc` warns.
- **Standards:** the brief's `Standards:` entries (CVE, CWE, CAPEC, MITRE ATT&CK), each with its catalogue, a link to its official page, its name and where the mapping came from, plus the method the generator followed (the `Method:` line); the summary table gets a *Standards* row. A lab whose brief has no `Standards:` line shows the IDs `mechanism.md` cites.
- **What it contains:** the brief's description; a sequence diagram of the first 30 frames that carry the exchange (payloads, non-TCP frames, connection openings and resets; in a trace without payloads, all but pure ACKs), a chart of frames over time and a pie of protocols; the protocol hierarchy, conversations and first 40 packets in a folded block.
- **Mechanism:** who is who, how the attack or protocol works, what this trace shows of it (with its diagrams), and the references, from `mechanism.md`. Every template ships one.
- **What was checked:** the trace's expectations and the last verification result.
- **How it was generated:** the command, `MODE`/`PCAP`, the resolved lab services, the brief's `Stand-ins:` mapping (fake-WAN labs), image IDs, registry digests and Dockerfile base images, tool and Docker versions, and the sha256 of every lab file (with a flag on any file changed since).
- **How to reproduce:** the steps, and what "the same" means. A trace crafted with `craft_pcap.py` reproduces byte for byte (same sha256). A lab capture reproduces as an equivalent trace that passes the same expectations but is never the same file: timestamps, TCP sequence numbers, client ports and the container addresses Docker assigns change on every run (addresses pinned in a fake-WAN lab stay the same).

To reproduce a trace, share the lab directory with it: the document lists the files that directory must hold.

</details>

<details>
<summary><strong>Configuration</strong></summary>

| Variable | Default | Used by |
|---|---|---|
| `CYBERLAB_TOOLS` | `cyberlab/tools:local` | the CLI: tools image for checks, capture and crafting |
| `CYBERLAB_TIMEOUT` | `300` | the CLI: seconds `run` waits for the generator before tearing the lab down |
| `CYBERLAB_HOME` | `$HOME/.cache/cyberlab` | `cyberlab labs`: also lists the labs there when given no directory. Versions before 1.3.0 created labs there; new labs go where you say, or in the directory the skill was invoked from |

</details>

<details>
<summary><strong>Project structure</strong></summary>

```text
.
├── skills/cyberlab/            the skill
│   ├── SKILL.md                agent instructions (Steps 0-6, hand-off report)
│   ├── scripts/
│   │   ├── cyberlab            CLI
│   │   ├── lab_policy.py       isolation policy for a resolved compose file
│   │   ├── verify.py           expectations check (tshark filters, counts, time windows, distinct values, spacing, endpoints)
│   │   ├── craft_pcap.py       synthetic traces: payloads behind real headers
│   │   ├── capture_profile.py  capture profiles: bad checksums, pcapng, snap length, ns timestamps
│   │   └── trace_doc.py        per-trace provenance and reproduction document
│   ├── references/             mission brief, standards (CVE, CWE, CAPEC, ATT&CK), lab authoring, crafted traces, capture profiles, safety
│   ├── assets/labs/            29 templates (cyberlab templates), e.g. ftp-bruteforce, port-scan, ddos-multi-source, loic, hoic, benign-noise, nat-gateway, metasploit-stage-4x, msf-live-session, dns, c2-http, smtp-delivery, http-delivery, ftp, tftp, snmp, samba-ad
│   ├── assets/tools/           the tools image (tcpdump, tshark, Python)
│   ├── evals/evals.json        agent-behaviour evals
│   └── docs/README.md          catalog page for the skill
├── examples/mmt-workbench/     example consumer, not part of the skill
├── assets/logo/                logo SVG variants, PNG exports, brand-showcase.html
└── tests/                      unit tests for trace_doc.py and the cyberlab CLI (python3 -m unittest discover -s tests)
```

`examples/mmt-workbench/` is an example *consumer* environment: a Linux image with mmt-dpi, mmt-security and mmt-plugin that replays cyberlab traces (`detect.sh`). See [its README](examples/mmt-workbench/README.md).

</details>

<details>
<summary><strong>Documentation</strong></summary>

- [`skills/cyberlab/SKILL.md`](skills/cyberlab/SKILL.md): the workflow the agent follows
- [`skills/cyberlab/references/mission.md`](skills/cyberlab/references/mission.md): mission brief, choosing the generator, `expect.json` format
- [`skills/cyberlab/references/standards.md`](skills/cyberlab/references/standards.md): finding and checking an attack's CVE, CWE, CAPEC and ATT&CK entries, `Standards: none — <why>`, and the documented method the generator follows
- [`skills/cyberlab/references/lab-authoring.md`](skills/cyberlab/references/lab-authoring.md): the lab contract, adapting a template, fake-WAN addresses, failures seen before
- [`skills/cyberlab/references/crafted.md`](skills/cyberlab/references/crafted.md): crafted (synthetic) traces, including *Crafted evidence traces* (`craft --script`)
- [`skills/cyberlab/references/safety.md`](skills/cyberlab/references/safety.md): threat model, why fake-WAN subnets are TEST-NET only, payload rules
- [`skills/cyberlab/docs/README.md`](skills/cyberlab/docs/README.md): skill overview
- [`examples/mmt-workbench/README.md`](examples/mmt-workbench/README.md): replaying traces with MMT

</details>

## Contributing

Bug reports, new templates and platform reports (Windows has not been run) are welcome: open an issue or a pull request on [montimage-projects/cyberlab](https://github.com/montimage-projects/cyberlab). Before proposing a template, run `cyberlab check` on it and `cyberlab run` for each mode in its `expect.json`, and include the output.

## License

Apache License 2.0: see [LICENSE](LICENSE). `skills/cyberlab/` carries its own copy ([`skills/cyberlab/LICENSE`](skills/cyberlab/LICENSE)), so the skill stays licensed when copied on its own.

The example consumer builds on Montimage's MMT tools: [mmt-dpi](https://github.com/Montimage/mmt-dpi), [mmt-security](https://github.com/Montimage/mmt-security) and [mmt-plugin-generator](https://github.com/Montimage/mmt-plugin-generator). The labs use tcpdump, tshark (Wireshark), ProFTPD, nginx and Redis.
