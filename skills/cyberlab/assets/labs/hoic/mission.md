# Mission: produce lab captures of HOIC's documented booster-style HTTP flood wire behaviour as a clean-room reimplementation, not the real tool
- Scope: HOIC (High Orbit Ion Cannon) booster-style multi-threaded HTTP GET flood against one nginx victim on an internal TEST-NET Docker network, as a clean-room Python reimplementation of the documented wire behaviour; for a DDoS/flood detection rule that keys on HOIC's booster signature (User-Agent/Referer/URL rotation).
- Consumer: montimage-projects/security-rule-generator DDoS and flood rules that key on HOIC's booster behaviour (many distinct User-Agents, Referers and randomized paths across concurrent GETs), so a rule can be checked against HOIC-flavoured traffic, not only the generic ddos-multi-source flood.
- Protocol: cleartext HTTP/1.1 over TCP port 80.
- Standards: CWE-400 Uncontrolled Resource Consumption (chosen by description); CAPEC-125 Flooding (chosen by description); ATT&CK T1499.002 Service Exhaustion Flood (chosen by description).
- Method: HOIC's documented "booster script" behaviour (behavioural reference: the public descriptions of HOIC's booster .hoic scripts, which rotate User-Agent and Referer lists and randomize the request URL across many concurrent GETs; not build provenance) → this lab reimplements only that wire behaviour in Python. It never builds or runs the real HOIC binary, which is a closed-source RealBasic Windows GUI tool with no auditable or pinnable source (references/safety.md).
- Tool modes: HOIC = http — booster-style multi-threaded HTTP GET flood with randomized User-Agent/Referer/URL rotation (public HOIC booster-script documentation); HOIC = GUI threads/power slider — not traced: a GUI control over the same http flood, no distinct wire behaviour; HOIC = closed-source binary execution — not traced: no auditable/pinnable source, out of scope (references/safety.md).
- Traces: http.pcap — a booster-style HTTP GET flood to the victim with many distinct User-Agents, many distinct Referers and randomized request paths (the HOIC signature), answered with HTTP 200, from one source.
- Traces: benign.pcap — a few ordinary paced HTTP GETs to the same victim from a single User-Agent to one path, no booster rotation, no flood.
- Generator: lab — a real nginx victim and real HTTP request/response framing with booster-style header variety are needed; a crafted trace cannot carry the concurrency or the real replies.
- Server/client: nginx:1.27-alpine victim (pinned by @sha256 digest); one stdlib Python multi-threaded flood client on python:3.12-slim (pinned by @sha256 digest). Every image is pinned by digest.
- Stand-ins: 198.51.100.2 is the victim, 198.51.100.3 the flood generator; no address outside TEST-NET-2 is used. CIC-IDS2018/US26 flood rates are DESIGN TARGETS only and are never tuned here; any US26 re-run is reported post-hoc.
- Destination: skills/cyberlab/assets/labs/hoic (named by issue #54).
- Out of scope: the real HOIC binary, its GUI, its booster-script execution of the closed-source tool, attacking any non-lab host, any external egress, connection rates high enough to drop capture packets, writing detection rules, running a detector, and tuning any threshold on the US26/CIC-IDS2018 evaluation captures.

## Log
- 2026-12-04: initial http (booster) and benign traces for issue #54 (clean-room HOIC reimplementation)
