# Mission: C2 reimplementations with source-cited wire markers: FakeTLS (TLS 1.3 impersonation) vs a real TLS 1.2 session
- Scope: C2 channels of tools that cannot run here, reimplemented byte-faithfully from their public source at a pinned commit, each trace's markers asserted against that source (fidelity entries); this first mode pair covers FakeTLS on TCP 443, for mmt-security, Snort 3 and Suricata 7 rules
- Consumer: the security-rule-generator skills, which replay the traces with test_rule.sh
- Protocol: TLS-shaped records over TCP 443 (FakeTLS); TLS 1.2 over TCP 443 (benign)
- Standards: T1001.003 Data Obfuscation: Protocol or Service Impersonation (https://attack.mitre.org/techniques/T1001/003/); no CVE, CWE or CAPEC entry describes it
- Method: raykaryshyn/FakeTLS at commit a8895ce19251b648d2e215c9b960f34e03f7be2a → the server reimplements server.go (ServerHello with rand.Read random, session id and key_share, then CCS and four fixed-length application_data records, lines 58-94) and the client reimplements client.c (ClientHello with glibc rand() seeded by time(0), lines 17-114); the RC4 shell is inert: the client sends `id` and `hostname`, the server answers a fixed string and executes nothing. TLS-shaped, so every claim uses cleartext record and handshake fields (safety rule 5)
- Tool modes: FakeTLS = faketls — the C2 session (server.go + client.c); tls-benign — not FakeTLS: a real TLS 1.2 session to the same port
- Traces: faketls.pcap — faketls: ClientHello 16 03 01 with an SNI from client.c's 14 names and TLS 1.3 suites, ServerHello 16 03 03 00 7a with random (not zero) random, session id and key_share and suite 13 02, CCS, fake EncryptedExtensions/Certificate/CertificateVerify/Finished records of 0x17, 0x343, 0x119 and 0x45 bytes, then RC4 application data; each marker has a fidelity entry citing server.go or client.c lines
- Traces: tls-benign.pcap — tls-benign: 3 real TLS 1.2 sessions to www.example.invalid with a real Certificate, no fixed 0x343-byte record
- Generator: lab — the FakeTLS byte layout and the server's real replies need a real TCP session; the C2 tool itself is a reimplementation (no binary is run, no source vendored)
- Server/client: python:3.12-slim-bookworm pinned by digest (stdlib only) for the FakeTLS server and client; the server image adds openssl 3.0.22 to make the tls-benign certificate at build
- Destination: skills/cyberlab/assets/labs/c2-http (template from the US26 batch-3 G3 lab g3-faketls, montimage-projects/security-rule-generator#91)
- Out of scope: a working C2 shell, real TLS 1.3 key agreement, the other batch-3 C2 reimplementations (Caldera Sandcat, Covenant, Metasploit reverse_http, regsvr32 scriptlet, XMRig Stratum), which are not yet in this template

## Log
- 2026-12-06: template from the US26 batch-3 g3-faketls lab (issue #79), its v3 generator; fidelity entries from server.go and client.c (issue #78)
