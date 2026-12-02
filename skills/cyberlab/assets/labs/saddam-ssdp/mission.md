# Mission: produce lab captures of Saddam's SSDP reflection behaviour against only lab addresses
- Scope: spoofed SSDP M-SEARCH reflection and amplification from a lab reflector to a lab victim, plus one ordinary benign SSDP discovery
- Consumer: security-rule-generator SSDP reflection coverage, which replays verified cyberlab traces while building detection rules
- Protocol: SSDP over UDP/1900
- Standards: ATT&CK T1498.002 Reflection Amplification (chosen by description)
- Method: OffensivePython/Saddam at commit 5e3a67b2d5af277b361278f70a6b07f7df3ccf09 sends `M-SEARCH` with a raw IP socket and the victim as source; this lab caps it at one thread, 10 packets/s for 5 s (at most 50 spoofed requests) and uses only TEST-NET lab addresses
- Traces: attack.pcap — spoofed M-SEARCH requests reach the reflector with the victim as source, and larger SSDP replies go to the victim
- Traces: benign.pcap — the victim itself sends one ordinary multicast SSDP discovery and the reflector answers it
- Generator: lab — the real Saddam sender, its Python 2.7-era pinject dependency and a UDP responder are needed for the packet shape and reflection
- Server/client: minimal Python SSDP responder (reflector); pinned-source Saddam on Python 2.7.18 (attacker); Python victim runner
- Stand-ins: 198.51.100.50 stands for the lab victim, 198.51.100.51 for the lab SSDP reflector and 198.51.100.52 for the attacker; no address outside TEST-NET-2 is used
- Destination: skills/cyberlab/assets/labs/saddam-ssdp (named by the issue)
- Out of scope: attacking any non-lab host, scanning real SSDP services, a botnet/C2, persistence, packet floods above the stated cap and outbound connectivity

## Log
- 2026-12-02: initial attack and benign SSDP reflection traces for issue #36
