# Mechanism: noisy benign background traffic (eight scenarios)

**Who is who:** the client of the four workstation scenarios is the lab's `generator` service, a HOME_NET workstation (198.51.100.163, pinned); the clients of the three internet scenarios are `internet-1`, `internet-2` and `internet-3` (198.51.100.177-179, pinned in 198.51.100.176/28), and in those modes the generator only waits for them and sends nothing. The clients of tls-retry-reset-nat are `home-1` .. `home-5` (198.51.100.226-230 on the internal home network 198.51.100.224/28) behind the `router` service, a home NAT router whose lab-side address is 198.51.100.180; the generator again only coordinates. The server is the `victim` service (198.51.100.162, pinned): nginx on port 80, port 443 left closed, and the `responders` sidecar in the victim's network namespace answering DNS (udp 53), SMB (tcp 445) and RDP (tcp 3389) on the same address. These are pinned TEST-NET stand-ins: a consumer sets `HOME_NET` to 198.51.100.160/28 so the internet sources count as external.

```mermaid
sequenceDiagram
  participant W as Workstation (generator)
  participant V as Victim (nginx and responders)
  participant I as Internet sources (internet-1..3)
  participant R as Home NAT router (home-1..5 behind it)
  W->>V: idle HTTP keep-alives, HTTPS retries, page load, DNS lookups
  V-->>W: ACKs, RST/ACK, HTTP 200, DNS answers
  I->>V: RDP connection requests, SMB IPC$ sessions, SYN probes
  V-->>I: Connection Confirm, SMB responses, SYN/ACK or RST/ACK
  R->>V: HTTPS retries from 5 devices, one address
  V-->>R: RST/ACK
```

Every scenario is ordinary traffic that a network carries all day, and each one has made a rule false-alarm: the benign traces of montimage-projects/security-rule-generator#91 were tidy, so rules that were silent in the lab fired on real traffic. A rule must stay silent on these traces unless its attack class excludes the scenario (`references/mission.md` → *Benign scenario library*).

What a detector sees, per scenario: a one-byte segment on an idle web connection that is neither HTTP nor TLS (win-keepalive); a burst of RST/ACK with sequence number 0 from a closed port (tls-retry-reset, internet-scan); many requests over a few persistent connections (browser-cdn-burst); AAAA and A lookups (dns); an RDP connection request from an external host answered by the victim (rdp); an anonymous IPC$ tree connect from an external host (smb); single SYN probes to 23, 445 and 3389 from several external hosts (internet-scan); bursts of 30 RST/ACK with sequence number 0 to one NAT address, 3 s apart (tls-retry-reset-nat).

How this lab produces it: real TCP stacks and servers. The only hand-built bytes are the keep-alive probe (the Linux kernel sends an empty keep-alive, so the workstation injects the one-byte variant through a raw socket, copying the connection's own sequence, acknowledgment, window and options) and the SMB and RDP responders' replies, which follow [MS-CIFS] and [MS-RDPBCGR] only as far as connection set-up.

## Knobs and their sources

Every knob default comes from an OS, browser or protocol source, never from the US26/CIC-IDS2018 evaluation captures or the #91 false-positive counts; expect.json is pinned to these defaults.

| Knob | Default | Scenarios | Source |
|---|---|---|---|
| `KEEPALIVE_SECONDS` | 45 | win-keepalive | [Chromium net/socket/tcp_socket_win.cc](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/net/socket/tcp_socket_win.cc): `kTCPKeepAliveSeconds = 45`, passed to SIO_KEEPALIVE_VALS as both the idle time and the probe interval on every client socket |
| `POOL_CONNECTIONS` | 6 | win-keepalive, tls-retry-reset, browser-cdn-burst, tls-retry-reset-nat | [Chromium net/socket/client_socket_pool_manager.cc](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/net/socket/client_socket_pool_manager.cc): at most 6 sockets per group (one host) in the normal pool |
| `PAGE_REQUESTS` | 71 | browser-cdn-burst | [Web Almanac 2024, Page Weight](https://almanac.httparchive.org/en/2024/page-weight): the median desktop page makes 71 requests |
| `SYN_RETRIES` | 2 | tls-retry-reset, tls-retry-reset-nat | [Microsoft KB 175523, Winsock TCP Connection Performance to Unused Ports](https://ftp.zx.net.nz/pub/archive/ftp.microsoft.com/MISC/KB/en-us/175/523.HTM) (archived copy): `TcpMaxConnectRetransmissions` default 2 (Windows 2000), and Winsock keeps resending the SYN after an RST/ACK until the retries are used up; the article covers legacy Windows |
| `SYN_RETRY_SECONDS` | 3 | tls-retry-reset, tls-retry-reset-nat | [Microsoft KB 175523](https://ftp.zx.net.nz/pub/archive/ftp.microsoft.com/MISC/KB/en-us/175/523.HTM) (archived copy): after an RST/ACK the time-out is not doubled, the connection waits the base time-out, and the initial time-out value is three seconds |
| `SCAN_PORTS` | 23,445,3389 | internet-scan | the ports internet-wide scanning targets: 23 (Telnet, [Understanding the Mirai Botnet, USENIX Security 2017](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/antonakakis)), 445 (SMB, [CISA: Indicators Associated With WannaCry Ransomware](https://www.cisa.gov/news-events/alerts/2017/05/12/indicators-associated-wannacry-ransomware)), 3389 (RDP, [CISA AA19-168A: Microsoft Operating Systems BlueKeep Vulnerability](https://www.cisa.gov/news-events/cybersecurity-advisories/aa19-168a)); each source probes each port once, the [ZMap](https://github.com/zmap/zmap/blob/main/src/zopt.ggo.in) default `--probes=1` |

Fixed values that are not knobs: the image's nginx closes an idle keep-alive connection after 65 s (`keepalive_timeout 65` in the [official nginx image](https://hub.docker.com/_/nginx)'s `/etc/nginx/nginx.conf`); DNS lookups ask AAAA then A for each name ([RFC 8305 section 3](https://www.rfc-editor.org/rfc/rfc8305#section-3)) for 5 names under `.invalid` ([RFC 2606](https://www.rfc-editor.org/rfc/rfc2606#section-2)) with a 300 s answer TTL; the three internet sources and the 1 s spacing between one source's probes are lab topology and pacing that no rule in the #91 re-test keys on. No Microsoft document was found that states Windows puts one garbage octet in its keep-alive: [RFC 1122 4.2.3.6](https://www.rfc-editor.org/rfc/rfc1122#section-4.2.3.6) permits that variant, and the [Wireshark User's Guide](https://www.wireshark.org/docs/wsug_html/) classifies a one-byte segment at SND.NXT-1 as a keep-alive for that reason; the lab takes the variant from the RFC, not from a dataset.

## Patterns from #91

Each scenario reproduces a false-positive pattern described in montimage-projects/security-rule-generator#91 (`examples/2026-12-02-attack-us26/evidence/fp/README.md`); only the described behaviour is used, never the dataset's counts. Whether a rule fires on these traces is measured by a separate post-hoc replay, never by tuning these defaults: `examples/2026-12-03-benign-noise-posthoc/README.md` holds the first one and the second pass, which replayed the variant below.

| Scenario | #91 pattern | #91 rules to re-test |
|---|---|---|
| win-keepalive | one-byte keep-alives on idle HTTP connections | Snort 1091053 |
| tls-retry-reset | HTTPS retries answered by RST/ACK | Snort 1091001, Suricata 1092002 |
| internet-scan | internet scanning of 23, 445 and 3389; closed ports reset | Snort 1091001, Suricata 1092002 |
| tls-retry-reset-nat | HTTPS retries answered by RST/ACK, from several devices behind one NAT address | Snort 1091001, Suricata 1092002 |
| rdp | inbound RDP from internet hosts | none of the #91 rules (ET Open 2001330, 2012709 only) |
| smb | internet SMB IPC$ access | none of the #91 rules (ET Open 2102465, 2102466 only) |
| browser-cdn-burst | none: a common benign burst | none mapped |
| dns | none: ordinary lookups | none mapped |

## Second-pass variant (designed after the first replay)

tls-retry-reset-nat was designed on 2026-12-04, after the first post-hoc replay (2026-12-03) found that tls-retry-reset and internet-scan stay under the reset counts of Snort 1091001 and Suricata 1092002 (issue #61). It was not part of the template the first replay tested, and the post-hoc report labels its replay as a second pass. The seven first-pass scenarios and every knob default are unchanged: no knob was raised. Each value the variant adds models a separately documented source, none of them the #91 rules or the US26/CIC-IDS2018 captures:

| Parameter | Value | Source |
|---|---|---|
| devices behind one NAT address | 5 | [Grover et al., Peeking behind the NAT: an empirical study of home networks (IMC 2013)](https://sarthakgrover.github.io/publication/peeking-nat2013.pdf): the median number of devices on a home 2.4 GHz network is about five |
| what each device does | the tls-retry-reset workstation: 6 sockets, 3 SYNs each, 3 s apart | the knob table above (Chromium's per-host pool, Microsoft KB 175523); the same knobs, unchanged |
| address sharing | every device leaves through one address (NAPT) | [RFC 3022 section 2.2](https://www.rfc-editor.org/rfc/rfc3022#section-2.2) (Network Address Port Translation); done with the [netfilter NAT HOWTO](https://www.netfilter.org/documentation/HOWTO/NAT-HOWTO.html)'s MASQUERADE |
| start times | the 5 devices start at one instant | not a measured value: the alignment most favourable to a per-destination count. A real spread of start times can only lower every window count, so a rule that stays silent here stays silent on spread starts, while a rule that fires here fires only when the devices' retries coincide |

Two assumptions make this an upper bound and are disclosed as such: every one of the five devices behaves as the cited Windows browser (Grover counts all devices, not browsers), and all of them retry the same closed :443 at once.

**Prediction, written before the capture.** 5 × 6 = 30 RST/ACK to 198.51.100.180 at t ≈ 0, 3 and 6 s, 90 in total, all to one destination. Suricata 1092002 (`track by_dst, count 20, seconds 5`) sees 30 in the first burst: predicted to alert. Snort 1091001 (`track by_dst, count 30, seconds 3`) needs a 31st reset within 3 s of the first; a burst holds exactly 30 and the next one comes about 3 s later, so whether it alerts depends on how the engine bounds the 3 s window: not predicted.

**No internet-scan variant (AC2 of #61).** Internet-wide scanners walk the IPv4 space in a random order ([ZMap's address permutation](https://github.com/zmap/zmap/blob/main/src/zopt.ggo.in), `--seed`), so one scanner reaches a given network at its probe rate × the network's share of 2^32 addresses. The resets that 1091001 and 1092002 count go to the scanner, one per probe at most. On this lab's HOME_NET 198.51.100.160/28 (16 addresses), in a 3 s window:

| Scanner rate | Source | Probes reaching the /28 in 3 s |
|---|---|---:|
| 100 packets/s | [masscan README](https://github.com/robertdavidgraham/masscan/blob/master/README.md): the default rate | 3 × 100 × 16 / 2^32 ≈ 0.000001 |
| 1.4 M packets/s | [ZMap paper (USENIX Security 2013)](https://zmap.io/paper.pdf): gigabit line speed; ZMap has no default rate and sends at line speed | 3 × 1,400,000 × 16 / 2^32 ≈ 0.016 |

Both rules need more than 20 or 30 resets to one destination within seconds; no cited scanner rate comes near on a small network, so no benign variant can model it without inventing a rate. A source that puts dozens of probes on one small network within seconds is targeted reconnaissance, which these rules are meant to catch. The same arithmetic on a /16 gives about 64 ZMap probes in 3 s; how many of them draw a reset depends on how many of those addresses are live hosts with the port closed, which only a capture of the monitored network could set, so it is left out.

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

## tls-retry-reset-nat.pcap
Roles: client = 198.51.100.180, server = victim

```mermaid
sequenceDiagram
  participant H as Home devices (home-1..5)
  participant R as Home NAT router
  participant V as Server, port 443 closed
  Note over H: all 5 start at one instant
  loop 6 sockets on each device, 30 in parallel
    loop 3 SYNs from the same local port, 3 s apart
      H->>R: SYN to the server
      R->>V: SYN to 443 from 198.51.100.180
      V-->>R: RST/ACK, SEQ 0
      R-->>H: RST/ACK
    end
  end
```

Five tls-retry-reset workstations behind one home router (second-pass variant, above); the trace shows them only as the router's lab-side address 198.51.100.180, the client named in Roles. The victim sees one address, 198.51.100.180, open 30 connection attempts at once and get 30 resets, three times, 3 s apart: 90 RST/ACK to one destination. The home LAN is internal and Docker drops a frame addressed outside a bridge's subnet, so the devices address the server as 198.51.100.225, the router's home-side address, which the router DNATs to the victim's :443 before MASQUERADE; on the lab network this is the same traffic a home router produces. Real capture.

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
- [Grover et al., Peeking behind the NAT: an empirical study of home networks (IMC 2013)](https://sarthakgrover.github.io/publication/peeking-nat2013.pdf) — about five devices on the median home 2.4 GHz network.
- [RFC 3022 section 2.2: Network Address Port Translation](https://www.rfc-editor.org/rfc/rfc3022#section-2.2) — many inside hosts share one outside address.
- [netfilter/iptables NAT HOWTO](https://www.netfilter.org/documentation/HOWTO/NAT-HOWTO.html) — DNAT and MASQUERADE as `router.sh` uses them.
- [masscan README](https://github.com/robertdavidgraham/masscan/blob/master/README.md) — the default rate of 100 packets/second.
- [ZMap: Fast Internet-Wide Scanning and its Security Applications (USENIX Security 2013)](https://zmap.io/paper.pdf) — scanning at gigabit line speed, 1.4 M packets/second.
- [nginx official image](https://hub.docker.com/_/nginx) — the image whose `nginx.conf` sets `keepalive_timeout 65`.
