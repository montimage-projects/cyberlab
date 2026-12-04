# Mission: produce lab captures of LOIC's documented TCP/UDP/HTTP flood wire behaviour as a clean-room reimplementation, not the real tool
- Scope: LOIC (Low Orbit Ion Cannon) TCP connect flood, UDP datagram flood and HTTP GET flood against one nginx victim on an internal TEST-NET Docker network, as a clean-room Python reimplementation of the documented wire behaviour; for a DDoS/flood detection rule.
- Consumer: montimage-projects/security-rule-generator DDoS and flood rules that key on LOIC's signature message payload and its per-mode flood shape, so a rule can be checked against LOIC-flavoured traffic (not only the generic ddos-multi-source flood).
- Protocol: cleartext HTTP/1.1 and raw TCP over TCP port 80; raw UDP datagrams to UDP port 80.
- Standards: CWE-400 Uncontrolled Resource Consumption (chosen by description); CAPEC-125 Flooding (chosen by description); ATT&CK T1499.002 Service Exhaustion Flood (TCP/HTTP floods, chosen by description); ATT&CK T1498.001 Direct Network Flood (UDP flood, chosen by description).
- Method: LOIC's documented flood modes (behavioural reference: the public Praetox/NewEraCracker LOIC source and its "TCP / UDP message" and HTTP flood options, not build provenance) → this lab reimplements only those wire behaviours in Python: a TCP connect flood and a UDP datagram flood that both carry LOIC's configurable signature message (marker: the tool's own name "Low Orbit Ion Cannon"), and an HTTP GET flood that carries the same marker as a query-string token. It never builds or runs the real LOIC binary, which is a Windows GUI tool whose only unattended interface is HIVEMIND IRC C2 (out of scope, references/safety.md).
- Tool modes: LOIC = tcp — TCP connect flood with the signature message (public LOIC source); LOIC = udp — UDP datagram flood with the signature message (public LOIC source); LOIC = http — HTTP GET flood with the signature token (public LOIC source); LOIC = HIVEMIND/IRC C2 — not traced: the only unattended LOIC interface is IRC-controlled botnet C2, out of scope (references/safety.md).
- Traces: tcp.pcap — many TCP connect-flood connections to the victim on port 80, each carrying the "Low Orbit Ion Cannon" signature in its payload, from one source.
- Traces: udp.pcap — many UDP datagrams to the victim on port 80, each carrying the "Low Orbit Ion Cannon" signature payload, from one source.
- Traces: http.pcap — many HTTP GET requests to the victim carrying the "Low_Orbit_Ion_Cannon" signature token in the query string, answered with HTTP 200.
- Traces: benign.pcap — a few ordinary paced HTTP GETs to the same victim, no signature, no flood.
- Generator: lab — a real multi-container topology with a real nginx victim is needed; the flood rate, the real server replies and the per-connection framing are what a crafted trace cannot carry.
- Server/client: nginx:1.27-alpine victim (pinned by @sha256 digest); one stdlib Python flood client and one stdlib Python UDP sink on python:3.12-slim (pinned by @sha256 digest). Every image is pinned by digest.
- Stand-ins: 198.51.100.2 is the victim, 198.51.100.3 the flood generator; no address outside TEST-NET-2 is used. CIC-IDS2018/US26 flood rates are DESIGN TARGETS only and are never tuned here; any US26 re-run is reported post-hoc.
- Destination: skills/cyberlab/assets/labs/loic (named by issue #54).
- Out of scope: the real LOIC binary, its GUI, its HIVEMIND IRC C2 / botnet control, attacking any non-lab host, any external egress, connection rates high enough to drop capture packets, writing detection rules, running a detector, and tuning any threshold on the US26/CIC-IDS2018 evaluation captures.

## Log
- 2026-12-04: initial tcp, udp, http and benign traces for issue #54 (clean-room LOIC reimplementation)
