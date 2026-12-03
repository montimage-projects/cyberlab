# Mission: a shared library of noisy benign scenarios that attack missions attach as extra benign traces

- Scope: benign background traffic that real networks carry and that rules tuned on tidy lab benign traces false-alarm on: Windows-style TCP keep-alives, HTTPS retries answered by resets, browser connection bursts, DNS lookups, inbound RDP and SMB sessions from the internet, and internet port scanning, all against one victim on an internal TEST-NET Docker network.
- Consumer: `montimage-projects/security-rule-generator` generator skills (mmt-, snort- and suricata-rule-generator), which pass each trace to `test_rule.sh` as an extra `--benign` trace so a rule must stay silent on it; the scenarios excluded for a rule's attack class go in as reported, non-gating traces (`references/mission.md` → *Benign scenario library*).
- Protocol: HTTP/1.1 over TCP 80; TCP 443 (closed); DNS over UDP 53; RDP X.224 over TCP 3389; SMB1 over TCP 445; TCP SYN probes to 23, 445 and 3389.
- Standards: none — benign behaviour evidence for false-positive tests, not an attack.
- Method: each scenario follows a documented OS, browser or protocol behaviour, cited per knob in mechanism.md (RFC 1122 4.2.3.6 and Chromium's Windows keep-alive delay, Microsoft KB 175523 Winsock retries, Chromium's per-host pool and the HTTP Archive median page, RFC 8305 DNS lookups, [MS-RDPBCGR] and [MS-CIFS] connection set-up, ZMap's one probe per port). The parameters are never tuned on the US26/CIC-IDS2018 evaluation captures, and any re-run of the montimage-projects/security-rule-generator#91 rules over these traces is reported as post-hoc.
- Traces: win-keepalive.pcap — benign: the workstation (generator) loads a page over a pool of 6 HTTP connections, leaves them idle, and after 45 s each connection sends a Windows-style keep-alive with one garbage octet 0x00 at SND.NXT-1, which the server acknowledges; nginx then closes the idle connections.
- Traces: tls-retry-reset.pcap — benign: the workstation tries HTTPS to the victim's closed port 443 on 6 sockets; each SYN is answered by RST/ACK with SEQ=0 and retried twice from the same port 3 s apart (Winsock behaviour), 18 SYNs and 18 resets.
- Traces: browser-cdn-burst.pcap — benign: one page load of 71 HTTP GETs over exactly 6 persistent connections to one host, every request answered with HTTP 200.
- Traces: dns.pcap — benign: AAAA and A lookups for 5 .invalid names against the lab resolver on the victim, every query answered NOERROR, and no other traffic.
- Traces: rdp.pcap — benign: 3 internet sources each send an X.224 Connection Request with an mstshash cookie and an RDP Negotiation Request to port 3389, and the victim answers each with a Connection Confirm; the generator sends nothing.
- Traces: smb.pcap — benign: 3 internet sources each negotiate SMB1, set up an anonymous session and connect to the IPC$ share on port 445; no Trans or Trans2 request; the generator sends nothing.
- Traces: internet-scan.pcap — benign: 3 internet sources each send one SYN to ports 23, 445 and 3389; port 23 answers RST/ACK, 445 and 3389 answer SYN/ACK; no payload; the generator sends nothing.
- Generator: lab — the scenarios are timing, retry and handshake behaviour of real TCP stacks and servers, which a crafted trace cannot carry.
- Server/client: nginx:1.27-alpine victim; stdlib Python DNS, SMB and RDP responders on python:3.12-slim in the victim's network namespace; stdlib Python workstation (`generator`, with NET_RAW for the keep-alive probe) and internet sources `internet-1`..`internet-3` on python:3.12-slim.
- Stand-ins: 198.51.100.160/28 = HOME_NET (victim 198.51.100.162, workstation 198.51.100.163); 198.51.100.176/28 = internet sources (198.51.100.177-179).
- Destination: skills/cyberlab/assets/labs/benign-noise (shared template; each consumer runs it in its own lab directory and references the traces by path)
- Out of scope: attack traffic, mixing the scenarios into attack traces, real credentials or exploits (no MS17-010 check), TLS payloads, running a detector, and tuning any parameter on the US26/CIC-IDS2018 evaluation captures.

## Log
- 2026-12-03: initial seven benign scenario traces for issue #53
