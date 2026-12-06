# Mission: fast-flux DNS for a C2 name (low TTL, rotating A set) from a real BIND 9 server, plus normal lookups with normal TTLs
- Scope: DNS fast flux (T1568.001) answered by an authoritative BIND 9 server, and the same server's normal answers, for mmt-security, Snort 3 and Suricata 7 rules
- Consumer: the security-rule-generator skills, which replay the traces with test_rule.sh (attack must alert, benign must stay silent)
- Protocol: DNS over UDP 53
- Standards: T1568.001 Dynamic Resolution: Fast Flux DNS (https://attack.mitre.org/techniques/T1568/001/); no CVE, CWE or CAPEC entry describes it
- Method: ATT&CK T1568.001 (several addresses swapped at high frequency behind one name, short TTL) → BIND 9 is authoritative for flux.invalid and replaces the 5-address A set of www.flux.invalid every 2 s by local dynamic update (TTL 30); dig asks once a second. The C2 session that would follow is not produced: the answers are TEST-NET-3 addresses no lab host holds
- Traces: dns-fastflux.pcap — 15 A queries for www.flux.invalid; each answer holds 5 A records with TTL 30, and the set rotates every 2 s (15 or more distinct addresses)
- Traces: dns-benign.pcap — 5 rounds of www.corp.invalid A (TTL 3600), corp.invalid MX and intranet.corp.invalid A (TTL 86400) from the same server: no TTL under 300 s
- Generator: lab — the rotation is a real server's dynamic update between real queries, with real answer framing
- Server/client: BIND 9.18.49 (bind9 1:9.18.49-1~deb12u3) on debian:12-slim pinned by digest; dig from bind9-dnsutils on the same base
- Stand-ins: 198.51.100.130 = the authoritative server; 198.51.100.140 = the client; 203.0.113.0/24 (TEST-NET-3) = the flux addresses
- Destination: skills/cyberlab/assets/labs/dns (template from the US26 batch-3 G4 dns lab, montimage-projects/security-rule-generator#91)
- Out of scope: the C2 traffic to the flux addresses, recursive resolution, DNSSEC, real domain names

## Log
- 2026-12-06: template from the US26 batch-3 G4 dns lab (issue #79): BIND only, Debian 12 packages pinned
