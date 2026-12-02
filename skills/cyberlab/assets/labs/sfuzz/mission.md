# Mission: produce real Simple-Fuzzer (SFuzz) TCP and UDP captures against a lab camera-service stand-in
- Scope: SFuzz network fuzzing traffic against a disposable victim web server and UDP listener, for security-rule-generator's Kitsune follow-up
- Consumer: montimage-projects/security-rule-generator#100, which replays verified cyberlab traces while building detection rules
- Protocol: HTTP-like TCP fuzzing to TCP 80; UDP datagrams to UDP 51002; IPv4 fragmentation of oversized UDP datagrams
- Standards: CAPEC-28 Fuzzing and ATT&CK T1595.002 Active Scanning: Vulnerability Scanning (chosen by description, checked at CAPEC and MITRE ATT&CK); no CVE/CWE is assigned because this is a generic technique rather than one implementation weakness
- Method: Mirsky et al.'s Kitsune paper names SFuzz for random commands to camera web-server CGIs; upstream Simple-Fuzzer documents `-T` TCP and `-U` UDP network modes → this lab runs the real pinned SFuzz binary against only the lab victim
- Tool modes: SFuzz `-T` TCP — upstream README/help, traced by attack-tcp.pcap; `-U` UDP — upstream README/help, traced by attack-udp.pcap; `-O` output — upstream README/help, not traced: writes payload cases locally rather than network traffic; `-u`/`-d` Unix stream/datagram — upstream help, not traced: local-only modes are not camera network traffic and this revision's fuzz loop does not hook up their senders
- Traces: attack-tcp.pcap — SFuzz `-T` TCP: malformed CGI/request-line fuzz inputs to TCP 80 with victim replies
- Traces: attack-udp.pcap — SFuzz `-U` UDP: three large datagrams to UDP 51002, fragmented by IPv4, with listener replies
- Traces: benign.pcap — ordinary HTTP plus one small UDP probe, with no fuzz markers and no IP fragments
- Generator: lab — the issue requires the real fuzzer, real socket behaviour and kernel IP fragmentation; a crafted trace would not prove the tool's modes
- Server/client: victim is a Python 3.12 standard-library HTTP/UDP responder on pinned `python:3.12-slim`; generator is SFuzz 0.7.1 built from apconole/Simple-Fuzzer commit 9c01dab0806e16d8aaa981e8757d3868fe67a489 on pinned Debian 12 slim
- Destination: skills/cyberlab/assets/labs/sfuzz (named by the issue)
- Out of scope: external targets, exploit execution, payload execution by the victim, evasion, credential use, persistence and any mutation of the captured traces

## Log
- 2026-12-02: initial attack-tcp, attack-udp and benign traces for issue #35
