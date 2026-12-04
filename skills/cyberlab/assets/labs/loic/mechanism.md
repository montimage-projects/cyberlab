# Mechanism: LOIC TCP/UDP/HTTP flood wire behaviour (clean-room reimplementation)

**Who is who:** the attacker is the lab's `generator` service, a Python reimplementation of LOIC's
documented flood behaviour; the victim is the lab's `victim` service, nginx answering on TCP port 80,
with a small UDP `sink` sidecar in the victim's network namespace that absorbs the UDP-mode datagrams
so they are delivered rather than answered by ICMP port-unreachable. The traffic comes from a
reimplementation of the documented wire behaviour, **not** from the real LOIC tool.

**Why the real tool is not run.** LOIC is a Windows GUI application; its only unattended interface is
the HIVEMIND IRC C2 channel (a botnet-control mode that is out of scope, references/safety.md). There
is no safe, pinnable, headless way to drive the genuine binary here, and running an untrusted prebuilt
Windows binary would violate the lab's payload rules (Docker is not a VM boundary). So this lab
reimplements only LOIC's documented flood *wire behaviour* in clean-room Python, honestly marked as a
reimplementation. See references/lab-authoring.md → *Windows-only tool images (Wine/Mono)* for the
(currently unverified) reference path a future genuinely source-buildable Windows tool would use.

```mermaid
flowchart LR
  a["attacker (generator)<br/>198.51.100.3"]
  v["victim (nginx + udp sink)<br/>198.51.100.2"]
  a -- "tcp: connect flood, signature message" --> v
  a -- "udp: datagram flood, signature message" --> v
  a -- "http: GET flood, signature token" --> v
  v -- "HTTP 200 (tcp/http)" --> a
```

How it works: LOIC floods a target in one of three modes. In TCP and UDP mode it repeatedly sends its
configurable "TCP / UDP message" string; the public tool's signature marker is its own name,
**Low Orbit Ion Cannon**. In HTTP mode it sends a flood of HTTP GET requests. This lab carries that
same marker in every attack trace so a detector can tell LOIC-flavoured traffic from a generic flood.

What a detector keys on: the "Low Orbit Ion Cannon" signature string in TCP payloads and UDP datagrams,
the same marker as a query-string token on the HTTP GET flood, and the per-mode flood shape (many
short TCP connections, many UDP datagrams, or many HTTP GETs) from a single source.

How this lab produces it: `loic_reimpl.py` is a clean-room Python reimplementation. It sends only to
the victim inside the RFC 5737 TEST-NET subnet configured in `docker-compose.yml`, carries a fixed
detection-string marker (never a working weapon), and opens no connection to any address outside the
lab. The generator exits non-zero on an unknown mode and never falls back to another mode's traffic.

## tcp.pcap

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (nginx)
  loop many short connections
    A->>V: SYN -> connect to :80
    A->>V: "Low Orbit Ion Cannon" signature message
    V-->>A: close
  end
```

A TCP connect flood: the generator opens many short connections to the victim on port 80, sending the
LOIC signature message on each. The trace shows the SYN flood shape and the signature marker in the
TCP payloads.

## udp.pcap

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant S as Victim UDP sink (:80)
  loop many datagrams
    A->>S: UDP datagram "Low Orbit Ion Cannon"
  end
  Note over S: the sink absorbs them, so no ICMP port-unreachable
```

A UDP datagram flood: the generator sends many datagrams to the victim on UDP port 80, each carrying
the LOIC signature message. The UDP sink on the victim absorbs them, so the trace shows the datagram
flood and the signature marker without ICMP port-unreachable noise.

## http.pcap

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (nginx)
  loop many GETs
    A->>V: GET /?id=Low_Orbit_Ion_Cannon
    V-->>A: HTTP 200
  end
```

An HTTP GET flood: the generator sends many GET requests carrying the "Low_Orbit_Ion_Cannon" signature
token in the query string, each answered by nginx with HTTP 200.

## benign.pcap

```mermaid
sequenceDiagram
  participant C as Client (generator)
  participant V as Server (nginx)
  loop a few paced requests
    C->>V: GET /
    V-->>C: HTTP 200
  end
```

A few ordinary paced HTTP GETs to the same victim, with no signature marker and no flood rate, for
contrast.

## References
- [NewEraCracker/LOIC](https://github.com/NewEraCracker/LOIC) — a public mirror of the LOIC source documenting its TCP/UDP "message" field and HTTP flood modes; read as documentation of the wire behaviour, never built or executed here.
- [CWE-400: Uncontrolled Resource Consumption](https://cwe.mitre.org/data/definitions/400.html) — the weakness a flood exploits.
- [CAPEC-125: Flooding](https://capec.mitre.org/data/definitions/125.html) — the attack pattern.
- [MITRE ATT&CK T1499.002: Service Exhaustion Flood](https://attack.mitre.org/techniques/T1499/002/) — the TCP/HTTP flood technique.
- [MITRE ATT&CK T1498.001: Direct Network Flood](https://attack.mitre.org/techniques/T1498/001/) — the UDP flood technique.
