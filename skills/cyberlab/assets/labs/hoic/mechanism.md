# Mechanism: HOIC booster-style HTTP flood wire behaviour (clean-room reimplementation)

**Who is who:** the attacker is the lab's `generator` service, a Python reimplementation of HOIC's
documented booster-script behaviour; the victim is the lab's `victim` service, nginx answering on TCP
port 80. The traffic comes from a reimplementation of the documented wire behaviour, **not** from the
real HOIC tool.

**Why the real tool is not run.** HOIC is a closed-source RealBasic Windows GUI application. There is
no auditable or pinnable source to build from, so there is no reproducible, inspectable way to run the
genuine binary here, and running an untrusted prebuilt Windows binary would violate the lab's payload
rules (references/safety.md; Docker is not a VM boundary). So this lab reimplements only HOIC's
documented booster *wire behaviour* in clean-room Python, honestly marked as a reimplementation. See
references/lab-authoring.md → *Windows-only tool images (Wine/Mono)* for the (currently unverified)
reference path a future genuinely source-buildable Windows tool would use.

```mermaid
flowchart LR
  a["attacker (generator)<br/>198.51.100.3<br/>N booster workers"]
  v["victim (nginx)<br/>198.51.100.2"]
  a -- "concurrent GETs, rotated User-Agent/Referer, randomized path" --> v
  v -- "HTTP 200" --> a
```

How it works: HOIC drives many concurrent HTTP GETs and loads "booster" scripts that rotate a list of
User-Agent and Referer strings and randomize the requested URL, so the flood does not look like one
client hammering one path. The HOIC signature a detector keys on is that **variety** — many distinct
User-Agents, Referers and paths in a short burst — rather than request volume alone.

What a detector keys on: a burst of HTTP GETs from one source carrying a high count of distinct
User-Agent values, distinct Referer values and distinct request paths (the booster rotation), which a
generic single-client flood or a benign browser session does not show.

How this lab produces it: `hoic_reimpl.py` runs several worker threads, each rotating the booster
User-Agent and Referer lists and randomizing the request path, all against the victim inside the
RFC 5737 TEST-NET subnet configured in `docker-compose.yml`. It carries no weaponized payload, opens
no connection outside the lab, and exits non-zero on an unknown mode without falling back.

## http.pcap

```mermaid
sequenceDiagram
  participant A as Attacker (N booster workers)
  participant V as Victim (nginx)
  loop concurrent GETs
    A->>V: GET /<random> (rotated User-Agent + Referer)
    V-->>A: HTTP 200
  end
```

The booster flood: many concurrent GETs to the victim carrying many distinct User-Agents, Referers and
randomized paths, each answered by nginx with HTTP 200. `expect.json` asserts the distinct-value
counts (the booster signature), not just the request count.

## benign.pcap

```mermaid
sequenceDiagram
  participant C as Client (generator)
  participant V as Server (nginx)
  loop a few paced requests
    C->>V: GET / (one User-Agent)
    V-->>C: HTTP 200
  end
```

A few ordinary paced GETs from a single User-Agent to one path, with no booster rotation and no flood
rate, for contrast.

## References
- [MITRE ATT&CK T1499.002: Service Exhaustion Flood](https://attack.mitre.org/techniques/T1499/002/) — the HTTP flood technique HOIC performs.
- [CWE-400: Uncontrolled Resource Consumption](https://cwe.mitre.org/data/definitions/400.html) — the weakness a flood exploits.
- [CAPEC-125: Flooding](https://capec.mitre.org/data/definitions/125.html) — the attack pattern.
- HOIC booster-script behaviour (rotating User-Agent/Referer lists, randomized URLs) is described in public DDoS-tool write-ups and the booster .hoic script format; read as documentation of the wire behaviour only, never built or executed here.
