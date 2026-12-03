# Mechanism: noisy benign background traffic (seven scenarios)

**Who is who:** the client of the four workstation scenarios is the lab's `generator` service, a HOME_NET workstation (198.51.100.163, pinned); the clients of the three internet scenarios are `internet-1`, `internet-2` and `internet-3` (198.51.100.177-179, pinned in 198.51.100.176/28), and in those modes the generator only waits for them and sends nothing. The server is the `victim` service (198.51.100.162, pinned): nginx on port 80, port 443 left closed, and the `responders` sidecar in the victim's network namespace answering DNS (udp 53), SMB (tcp 445) and RDP (tcp 3389) on the same address. These are pinned TEST-NET stand-ins: a consumer sets `HOME_NET` to 198.51.100.160/28 so the internet sources count as external.

```mermaid
sequenceDiagram
  participant W as Workstation (generator)
  participant V as Victim (nginx and responders)
  participant I as Internet sources (internet-1..3)
  W->>V: idle HTTP keep-alives, HTTPS retries, page load, DNS lookups
  V-->>W: ACKs, RST/ACK, HTTP 200, DNS answers
  I->>V: RDP connection requests, SMB IPC$ sessions, SYN probes
  V-->>I: Connection Confirm, SMB responses, SYN/ACK or RST/ACK
```

Every scenario is ordinary traffic that a network carries all day, and each one has made a rule false-alarm: the benign traces of montimage-projects/security-rule-generator#91 were tidy, so rules that were silent in the lab fired on real traffic. A rule must stay silent on these traces unless its attack class excludes the scenario (`references/mission.md` → *Benign scenario library*).

What a detector sees, per scenario: a one-byte segment on an idle web connection that is neither HTTP nor TLS (win-keepalive); a burst of RST/ACK with sequence number 0 from a closed port (tls-retry-reset, internet-scan); many requests over a few persistent connections (browser-cdn-burst); AAAA and A lookups (dns); an RDP connection request from an external host answered by the victim (rdp); an anonymous IPC$ tree connect from an external host (smb); single SYN probes to 23, 445 and 3389 from several external hosts (internet-scan).

How this lab produces it: real TCP stacks and servers. The only hand-built bytes are the keep-alive probe (the Linux kernel sends an empty keep-alive, so the workstation injects the one-byte variant through a raw socket, copying the connection's own sequence, acknowledgment, window and options) and the SMB and RDP responders' replies, which follow [MS-CIFS] and [MS-RDPBCGR] only as far as connection set-up.

## Knobs and their sources

Every knob default comes from an OS, browser or protocol source, never from the US26/CIC-IDS2018 evaluation captures or the #91 false-positive counts; expect.json is pinned to these defaults.

| Knob | Default | Scenarios | Source |
|---|---|---|---|
| `KEEPALIVE_SECONDS` | 45 | win-keepalive | [Chromium net/socket/tcp_socket_win.cc](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/net/socket/tcp_socket_win.cc): `kTCPKeepAliveSeconds = 45`, passed to SIO_KEEPALIVE_VALS as both the idle time and the probe interval on every client socket |
| `POOL_CONNECTIONS` | 6 | win-keepalive, tls-retry-reset, browser-cdn-burst | [Chromium net/socket/client_socket_pool_manager.cc](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/net/socket/client_socket_pool_manager.cc): at most 6 sockets per group (one host) in the normal pool |
| `PAGE_REQUESTS` | 71 | browser-cdn-burst | [Web Almanac 2024, Page Weight](https://almanac.httparchive.org/en/2024/page-weight): the median desktop page makes 71 requests |
| `SYN_RETRIES` | 2 | tls-retry-reset | [Microsoft KB 175523, Winsock TCP Connection Performance to Unused Ports](https://ftp.zx.net.nz/pub/archive/ftp.microsoft.com/MISC/KB/en-us/175/523.HTM) (archived copy): `TcpMaxConnectRetransmissions` default 2 (Windows 2000), and Winsock keeps resending the SYN after an RST/ACK until the retries are used up; the article covers legacy Windows |
| `SYN_RETRY_SECONDS` | 3 | tls-retry-reset | [Microsoft KB 175523](https://ftp.zx.net.nz/pub/archive/ftp.microsoft.com/MISC/KB/en-us/175/523.HTM) (archived copy): after an RST/ACK the time-out is not doubled, the connection waits the base time-out, and the initial time-out value is three seconds |
| `SCAN_PORTS` | 23,445,3389 | internet-scan | the ports internet-wide scanning targets: 23 (Telnet, [Understanding the Mirai Botnet, USENIX Security 2017](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/antonakakis)), 445 (SMB, [CISA: Indicators Associated With WannaCry Ransomware](https://www.cisa.gov/news-events/alerts/2017/05/12/indicators-associated-wannacry-ransomware)), 3389 (RDP, [CISA AA19-168A: Microsoft Operating Systems BlueKeep Vulnerability](https://www.cisa.gov/news-events/cybersecurity-advisories/aa19-168a)); each source probes each port once, the [ZMap](https://github.com/zmap/zmap/blob/main/src/zopt.ggo.in) default `--probes=1` |

Fixed values that are not knobs: the image's nginx closes an idle keep-alive connection after 65 s (`keepalive_timeout 65` in the [official nginx image](https://hub.docker.com/_/nginx)'s `/etc/nginx/nginx.conf`); DNS lookups ask AAAA then A for each name ([RFC 8305 section 3](https://www.rfc-editor.org/rfc/rfc8305#section-3)) for 5 names under `.invalid` ([RFC 2606](https://www.rfc-editor.org/rfc/rfc2606#section-2)) with a 300 s answer TTL; the three internet sources and the 1 s spacing between one source's probes are lab topology and pacing that no rule in the #91 re-test keys on. No Microsoft document was found that states Windows puts one garbage octet in its keep-alive: [RFC 1122 4.2.3.6](https://www.rfc-editor.org/rfc/rfc1122#section-4.2.3.6) permits that variant, and the [Wireshark User's Guide](https://www.wireshark.org/docs/wsug_html/) classifies a one-byte segment at SND.NXT-1 as a keep-alive for that reason; the lab takes the variant from the RFC, not from a dataset.

## Patterns from #91

Each scenario reproduces a false-positive pattern described in montimage-projects/security-rule-generator#91 (`examples/2026-12-02-attack-us26/evidence/fp/README.md`); only the described behaviour is used, never the dataset's counts. Whether a rule fires on these traces is measured by a separate post-hoc replay, never by tuning these defaults: `examples/2026-12-03-benign-noise-posthoc/README.md` holds the first one.

| Scenario | #91 pattern | #91 rules to re-test |
|---|---|---|
| win-keepalive | one-byte keep-alives on idle HTTP connections | Snort 1091053 |
| tls-retry-reset | HTTPS retries answered by RST/ACK | Snort 1091001, Suricata 1092002 |
| internet-scan | internet scanning of 23, 445 and 3389; closed ports reset | Snort 1091001, Suricata 1092002 |
| rdp | inbound RDP from internet hosts | none of the #91 rules (ET Open 2001330, 2012709 only) |
| smb | internet SMB IPC$ access | none of the #91 rules (ET Open 2102465, 2102466 only) |
| browser-cdn-burst | none: a common benign burst | none mapped |
| dns | none: ordinary lookups | none mapped |

## win-keepalive.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant W as Workstation (generator)
  participant V as Server (nginx)
  loop 6 pooled connections
    W->>V: SYN, GET, HTTP 200 on a keep-alive connection
  end
  Note over W,V: 45 s idle
  loop each of the 6 connections, within 2 s
    W->>V: keep-alive, 1 byte 0x00 at SND.NXT-1
    V-->>W: ACK
  end
  Note over W,V: 65 s after its request nginx closes each idle connection
  V->>W: FIN on each connection
```

The probe repeats an already acknowledged byte, so the server answers with a plain ACK and the connection carries on. A rule that counts non-HTTP, non-TLS data to a web port per source sees 6 one-byte segments within 2 s from one host. The expectations check the one garbage octet, the absence of empty Linux-style probes, the server's ACK of every probe and the 45 s of idle time before the first one. Real capture.

## tls-retry-reset.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant W as Workstation (generator)
  participant V as Server, port 443 closed
  loop 6 sockets in parallel
    loop 3 SYNs from the same local port, 3 s apart
      W->>V: SYN to 443
      V-->>W: RST/ACK, SEQ 0
    end
  end
```

A closed port answers every SYN with RST/ACK and sequence number 0 ([RFC 9293 3.10.7.1](https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.1)), and Winsock sends the SYN again after each reset. 18 resets reach the workstation, 6 at a time. The Linux client reopens the same local port for each retry, which gives the same wire pattern with a new initial sequence number per SYN, where Windows would resend the same one. Real capture.

## browser-cdn-burst.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant W as Browser (generator)
  participant V as Edge server (nginx)
  W->>V: SYN, GET the page
  V-->>W: HTTP 200
  W->>V: 5 more SYNs, the pool reaches 6 connections
  loop 70 subresources over the 6 persistent connections
    W->>V: GET asset
    V-->>W: HTTP 200
  end
```

One page load: 71 requests, exactly 6 connections, every request answered with HTTP 200. Real capture.

## dns.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant W as Workstation (generator)
  participant V as Lab resolver (responders)
  loop 5 names under .invalid
    W->>V: AAAA query
    V-->>W: NOERROR, no address
    W->>V: A query
    V-->>W: NOERROR, one address, TTL 300
  end
```

Ten queries from fresh source ports and ten answers, nothing else. Real capture.

## rdp.pcap
Roles: client = internet-1, client = internet-2, client = internet-3, server = victim

```mermaid
sequenceDiagram
  participant I as Internet sources (internet-1..3)
  participant V as Victim RDP responder
  loop each of 3 sources, 0.7 s apart
    I->>V: X.224 Connection Request, mstshash cookie, RDP Negotiation Request
    V-->>I: X.224 Connection Confirm, RDP Negotiation Response
    I->>V: FIN
  end
```

The request follows [MS-RDPBCGR 2.2.1.1](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/18a27ef9-6f9a-4501-b000-94b1fe3c2c10) with the cookie `mstshash=Administrator`, the name of Windows' built-in account and no credential; the session stops before TLS, as an internet login attempt that gives up does. The victim's Connection Confirm is a response to an external host. Real capture.

## smb.pcap
Roles: client = internet-1, client = internet-2, client = internet-3, server = victim

```mermaid
sequenceDiagram
  participant I as Internet sources (internet-1..3)
  participant V as Victim SMB responder
  loop each of 3 sources, 0.7 s apart
    I->>V: SMB1 Negotiate, NT LM 0.12
    V-->>I: Negotiate response
    I->>V: anonymous Session Setup AndX
    V-->>I: Session Setup response
    I->>V: Tree Connect AndX to IPC$
    V-->>I: Tree Connect response
  end
```

Connection set-up only ([MS-CIFS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cifs/d416ff7c-c536-406e-a951-4f04b2fd1d2b) Negotiate, Session Setup AndX, Tree Connect AndX): no Trans or Trans2 request, so no MS17-010 check and no exploit bytes (`references/safety.md` rule 2). Real capture.

## internet-scan.pcap
Roles: client = internet-1, client = internet-2, client = internet-3, server = victim

```mermaid
sequenceDiagram
  participant I as Internet sources (internet-1..3)
  participant V as Victim
  loop each source, one probe per port, 1 s apart
    I->>V: SYN to 23
    V-->>I: RST/ACK, SEQ 0
    I->>V: SYN to 445 and to 3389
    V-->>I: SYN/ACK, then the source closes
  end
```

Nine probes from three external hosts, no payload. Real capture.

## References

- [RFC 1122 section 4.2.3.6: TCP Keep-Alives](https://www.rfc-editor.org/rfc/rfc1122#section-4.2.3.6) — the keep-alive at SND.NXT-1, with or without one garbage octet.
- [RFC 9293 section 3.10.7.1: CLOSED state](https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.1) — a closed port answers a SYN with RST/ACK and SEQ 0.
- [RFC 8305 section 3](https://www.rfc-editor.org/rfc/rfc8305#section-3) — AAAA then A queries for each name.
- [RFC 2606 section 2](https://www.rfc-editor.org/rfc/rfc2606#section-2) — the `.invalid` names used in DNS and HTTP Host headers.
- [Chromium net/socket/tcp_socket_win.cc](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/net/socket/tcp_socket_win.cc) — the 45 s keep-alive on Windows client sockets.
- [Chromium net/socket/client_socket_pool_manager.cc](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/net/socket/client_socket_pool_manager.cc) — 6 sockets per host.
- [Web Almanac 2024, Page Weight](https://almanac.httparchive.org/en/2024/page-weight) — 71 requests on the median desktop page.
- [Microsoft KB 175523, Winsock TCP Connection Performance to Unused Ports](https://ftp.zx.net.nz/pub/archive/ftp.microsoft.com/MISC/KB/en-us/175/523.HTM) (archived copy) — SYN retries after RST/ACK without backoff.
- [MS-RDPBCGR: Client X.224 Connection Request PDU](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/18a27ef9-6f9a-4501-b000-94b1fe3c2c10) — the RDP connection request and its negotiation.
- [MS-CIFS: Common Internet File System (CIFS) Protocol](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cifs/d416ff7c-c536-406e-a951-4f04b2fd1d2b) — SMB1 Negotiate, Session Setup AndX and Tree Connect AndX.
- [Understanding the Mirai Botnet (USENIX Security 2017)](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/antonakakis) — Telnet port 23 scanning.
- [CISA: Indicators Associated With WannaCry Ransomware](https://www.cisa.gov/news-events/alerts/2017/05/12/indicators-associated-wannacry-ransomware) — SMB port 445 scanning.
- [CISA AA19-168A: Microsoft Operating Systems BlueKeep Vulnerability](https://www.cisa.gov/news-events/cybersecurity-advisories/aa19-168a) — RDP port 3389 exposure.
- [ZMap options (zopt.ggo.in)](https://github.com/zmap/zmap/blob/main/src/zopt.ggo.in) — one probe per target and port by default.
- [Wireshark User's Guide](https://www.wireshark.org/docs/wsug_html/) — a segment of zero or one byte at SND.NXT-1 is analysed as a keep-alive.
- [nginx official image](https://hub.docker.com/_/nginx) — the image whose `nginx.conf` sets `keepalive_timeout 65`.
