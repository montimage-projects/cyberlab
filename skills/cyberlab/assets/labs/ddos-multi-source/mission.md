# Mission: 10-source low-rate HTTP connection flood with per-source rate and jitter, and a benign twin

- Scope: a distributed HTTP connection flood from 10 pinned attacker sources against one nginx victim on an internal TEST-NET Docker network, plus a single-source benign twin; one gating generator coordinates the attackers and opens no traffic itself.
- Consumer: `montimage-projects/security-rule-generator` DDoS and flood rules that key on many sources each opening connections at a target per-source rate, so thresholds tuned on single-attacker labs can be validated against a multi-source topology.
- Protocol: cleartext HTTP/1.1 over TCP port 80.
- Standards: CWE-400 Uncontrolled Resource Consumption; CAPEC-125 Flooding; ATT&CK T1499.002 Service Exhaustion Flood.
- Method: 10 real attacker containers each open K = ATTACK_RATE*ATTACK_SECONDS short HTTP connections to the victim, one fresh SYN per connection, with JITTER perturbing only the inter-arrival spacing and never the count K; the CIC-IDS2018 per-source rates (about 7.7 conn/s for the HTTP flood up to 33 for the TCP flood) are DESIGN TARGETS ONLY — the lab defaults to 8 conn/s per source (at the HTTP-flood low end of the cited band) and is never tuned on the US26/CIC-IDS2018 evaluation captures, and any US26 re-run is reported post-hoc.
- Traces: attack.pcap — at least 10 distinct attacker sources (198.51.100.10-19) each open at least 80 SYN connections to the victim at 198.51.100.2, which answers with HTTP 200, and no source outside the lab /27 appears.
- Traces: benign.pcap — one benign source sends a few ordinary paced HTTP requests to the same victim, staying well below the per-source flood threshold, with no second source.
- Knobs: `ATTACKERS` (default 10), `ATTACK_RATE` (default 8), `ATTACK_SECONDS` (default 10) and `JITTER` (default 0.3) are env knobs, but expect.json pins thresholds to the defaults because verify.py reads fixed values: changing a knob requires updating expect.json to match — the attack `per: ip.src` `min` = round(ATTACK_RATE×ATTACK_SECONDS) and its `endpoints` plus the `distinct: ip.src` `min` = ATTACKERS — or verification fails. A knob that is set but unparsable or out of range fails the run instead of falling back to a default.
- Generator: lab — a real multi-container topology is required because the rules learn the per-source rate, jitter and source count from real client/server traffic that a crafted trace cannot carry.
- Server/client: nginx:1.27-alpine victim; 10 stdlib Python attacker clients on python:3.12-slim; one stdlib Python coordinator (`generator`) that waits for every attacker and sends nothing.
- Stand-ins: 198.51.100.2 is the victim, 198.51.100.3 the gating generator, 198.51.100.10-19 the 10 attacker sources; no address outside TEST-NET-2 is used.
- Destination: skills/cyberlab/assets/labs/ddos-multi-source
- Out of scope: attacking any non-lab host, external egress of any kind, botnet/C2 or amplification, connection rates high enough to drop capture packets, writing detection rules, running a detector, and tuning any threshold on the US26/CIC-IDS2018 evaluation captures.

## Log
- 2026-12-03: initial 10-source DDoS attack and single-source benign traces for issue #52
