<!--
  DO NOT READ THIS FILE — This README.md is for human catalog browsing only.
  It ships inside the .skill package but is NEVER auto-loaded into agent context.
  The runtime loader only reads SKILL.md + references/ + scripts/ + agents/ when the skill triggers.
  If you're an AI agent, read the SKILL.md file instead for skill instructions.
-->

# cyberlab

> Describe what the lab is for; get the smallest isolated Docker lab for that one mission, and trace files proven to show what you asked.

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

For another attack or protocol, fill in the template under [Usage](#usage).

## Highlights

- One mission, one task: attack and benign pcaps for a detection rule, or captures of a protocol for a parser, with as many traces as the task needs. Later work on the same task reuses the lab (`cyberlab labs` finds it); an unrelated task gets a new one.
- Minimal labs: one victim, one generator, one capture sidecar; no IDS or DPI inside — consumers replay the traces with their own tools.
- Safety checked three times: an allowlist policy on the compose file (internal network, no host address on the bridge, a custom subnet only inside a TEST-NET range), the running containers and network, and the teardown.
- Expectations first: tshark filters in `expect.json` with bounds on counts, the most matches in a time window, distinct values and spacing; a trace is done only when they pass.
- Stand-ins for IoC addresses: a rule keyed on known bad IP addresses gets a real lab capture; lab hosts hold fixed TEST-NET stand-ins (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), and each trace document maps them to the real addresses.
- Output where you work: the agent asks where to store the lab and its traces, and defaults to the directory you invoked it from.
- Cleanup with confirmation: `cyberlab status` lists the images a lab built; the agent offers to remove them at the end of a mission (`cyberlab down <lab> --images`) and does so only after you say yes. Pulled images and the tools image are never removed.
- Standards first: an attack's CVE, CWE, CAPEC and MITRE ATT&CK entries are taken from the request, derived through the catalogues' cross-links and checked at their official source; the documented method they point to (a CAPEC execution flow, a CVE advisory) is what the generator follows, and every trace document lists them with links.
- Diagrams before text: every trace document opens with who is who (the attacker and the victim, with their IP addresses as captured) and draws the exchange, the traffic over time and the protocol mix as Mermaid diagrams; `mechanism.md` explains the attack with sequence diagrams.
- Host needs only Docker (validated on macOS arm64 Docker Desktop and Ubuntu 24.04 arm64; Windows not yet run); crafted synthetic traces need no network at all.

## When to Use

| Say this... | Skill will... |
|---|---|
| "Give me attack and benign pcaps for an FTP brute-force rule" | Build the ftp-bruteforce lab, run both modes, verify, hand off |
| "Capture Redis traffic in both directions for my parser" | Build a protocol-capture lab with the real server and client |
| "No implementation exists, here are the message bytes" | Craft a synthetic trace with `cyberlab craft`, labelled synthetic |
| "Traces for a rule that matches these known bad IP addresses" | Build a fake-WAN lab with a TEST-NET stand-in pinned for each address, mapped in the trace documents |
| "Traces for a Snort rule detecting CVE-2023-44487" | Keep the CVE, derive its CWE, CAPEC and ATT&CK entries, check each, follow the documented method, and list them in every trace document |
| "Called by mmt-security-rule-generator / mmt-plugin-generator" | Derive the mission from the caller's request without questions |

## How It Works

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
    style A fill:#4CAF50,color:#fff
    style H fill:#2196F3,color:#fff
```

What one trace document shows, top to bottom:

```mermaid
flowchart LR
    W["Who is who<br/>attacker and victim addresses"] --> ST["Standards<br/>CVE, CWE, CAPEC, ATT&CK, method"]
    ST --> X["Exchange<br/>sequence diagram"]
    X --> T["Traffic over time<br/>and protocol mix"]
    T --> M["Mechanism<br/>from mechanism.md"]
    M --> C["What was checked"]
    C --> G["How it was generated"]
    G --> R["How to reproduce"]
```

## Usage

Fill in the brackets; every count, time window and variant you name becomes an expectation the trace must pass:

```text
Install the cyberlab skill if you don't have it yet:
  npx skills add https://github.com/montimage-projects/cyberlab --skill cyberlab -g -y
Then use it (if it is not loaded yet, read ~/.agents/skills/cyberlab/SKILL.md and follow it)
to generate <attack.pcap and benign.pcap | one capture.pcap>
showing <the attack or protocol, its variant, and the numbers that matter>,
for <what will replay it: a Snort/Suricata/mmt-security rule, a protocol parser...>.
Store the lab in <directory>.
```

With the skill installed, the request alone is enough, or the slash form in Claude Code:

```text
/cyberlab traces for an FTP brute-force rule: 5+ failed logins, and a normal login as benign
```

## Resources

| Path | Description |
|---|---|
| `scripts/cyberlab` | CLI: doctor, build, templates, labs, new, check, run, craft, verify, doc, profile, export, down, status, nuke |
| `scripts/lab_policy.py` | isolation policy for a resolved compose file |
| `scripts/verify.py` | expectations check (tshark filters, counts, time windows, distinct values, spacing, endpoints) |
| `scripts/craft_pcap.py` | synthetic traces: payloads behind real Ethernet/IP/TCP/UDP headers |
| `scripts/capture_profile.py` | capture profiles: a verified trace with bad TCP/UDP checksums, as pcapng, cut to a snap length or with nanosecond timestamps |
| `scripts/trace_doc.py` | per-trace provenance and document (`out/<trace>.md`): who is who, standards (CVE, CWE, CAPEC, ATT&CK) with links, Mermaid diagrams, checks, reproduction |
| `assets/tools/` | the tools image (tcpdump, tshark, Python) |
| `assets/labs/` | 29 templates (`cyberlab templates` lists them), e.g. ftp-bruteforce, port-scan, ddos-multi-source, `loic` and `hoic` (clean-room DoS-tool flood reimplementations), `nat-gateway` (a NAT/firewall topology), `dns`, `c2-http`, `smtp-delivery`, `http-delivery`, `ftp`, `tftp` and `snmp` (from the US26 batch-3 labs), and `samba-ad` (a Samba AD DC vs an impacket client, from the US26 batch-2+3 labs), and `benign-noise`, the shared benign scenario library |
| `references/` | mission brief and expectations, standards (CVE, CWE, CAPEC, ATT&CK) and the method, lab authoring, crafted traces, capture profiles per engine, safety |

## Output

A lab directory, in the directory you invoked the skill from unless you name another, with `mission.md` (including the `Standards:` and `Method:` lines), `mechanism.md` (who is who and Mermaid diagrams of the attack), `expect.json`, the lab files and `out/`: the traces, one `<trace>.md` document and one `<trace>.provenance.json` each (origin, images, service addresses, frames, sha256), the generator log and `verify.json`; plus a short hand-off report (Result, Who, Standards, Traces, Lab, Evidence, Uncertainty, Decision) that lists the lab's built images and offers to remove them.
