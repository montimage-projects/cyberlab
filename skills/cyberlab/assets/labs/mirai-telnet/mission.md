# Mission: produce lab captures of Mirai's documented scanner and telnet brute-force wire behaviour as a reimplementation, not the bot
- Scope: Mirai scanner SYNs and telnet password guessing against a lab telnet server, for security-rule-generator's Kitsune follow-up
- Consumer: montimage-projects/security-rule-generator#100, which replays verified cyberlab traces while building detection rules
- Protocol: Telnet over TCP 23; scanner probes over TCP 23 and 2323; ARP on the lab network
- Standards: CWE-307 Improper Restriction of Excessive Authentication Attempts (chosen by description); CAPEC-49 Password Brute Forcing (chosen by description); ATT&CK T1110.001 Password Guessing (chosen by description)
- Method: jgamblin/Mirai-Source-Code `mirai/bot/scanner.c` (behavioral reference commit 4889a6f797237f1d4210839bcefd9f89c57c0770, not build provenance) documents SYNs to port 23, every tenth probe to port 2323, `tcph->seq = iph->daddr`, and its public credential table → this lab reimplements only those wire behaviours in Python; it never builds or runs Mirai's bot, loader, killer or C2
- Traces: scan.pcap — at least 26 scanner SYNs inside the TEST-NET lab subnet, most to 23 with 2-4 to 2323, each with sequence number equal to the destination address, and at least 20 ARP requests in a 1 s window
- Traces: bruteforce.pcap — failed public-table telnet logins followed by successful admin/admin
- Traces: benign.pcap — ordinary admin telnet logins and ordinary ARP, with no failed login or scan-port variety
- Generator: lab — timing, ARP and real telnet server responses are needed; the scanner behaviour is a reimplementation of the cited source rather than the bot itself
- Server/client: BusyBox telnetd on pinned Alpine 3.20 (victim); Python 3.12 standard-library client and raw-IP probe generator
- Stand-ins: the 198.51.100.224/27 TEST-NET subnet stands for the arbitrary public Internet range Mirai would scan; no real target address is used
- Destination: skills/cyberlab/assets/labs/mirai-telnet (named by the issue)
- Out of scope: Mirai's bot binary, attack modules, killer, loader, C2, shell commands after login, credential theft, persistence and any target outside the lab subnet

## Log
- 2026-12-02: initial scan, bruteforce and benign traces for issue #38
