# Mechanism: Simple-Fuzzer TCP and UDP network fuzzing

**Who is who:** the attacker is the lab's `generator` service, running the real SFuzz binary built from the pinned upstream source archive; the victim is the lab's `victim` service, a disposable Python responder that answers HTTP on TCP/80 and datagrams on UDP/51002 without executing input. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (web and UDP responder)
  loop TCP mode
    A->>V: malformed HTTP/CGI fuzz request on TCP 80
    V-->>A: small HTTP response
  end
  loop UDP mode, three large datagrams
    A->>V: fragmented UDP datagram to port 51002
    V-->>A: small UDP acknowledgement
  end
```

How it works: Simple Fuzzer (SFuzz) is Aaron Conole's config-file driven block and mutation fuzzer. The Kitsune paper names SFuzz as the tool that searched for camera web-server CGI vulnerabilities by sending random commands. Upstream documents TCP and UDP network modes plus an output mode; the command help also exposes Unix-stream and Unix-datagram names, although their senders are not hooked into this revision's fuzz loop. This lab covers the two network modes that can produce camera-like wire evidence.

What a detector keys on: repeated malformed or unusually long HTTP request data on TCP/80 in TCP mode; UDP datagrams to port 51002 in UDP mode; and, for the large UDP cases, chains of IPv4 fragments sharing one datagram identity. Benign traffic uses the same services without fuzz markers or fragmentation.

How this lab produces it: the generator image compiles SFuzz 0.7.1 from `apconole/Simple-Fuzzer` commit `9c01dab0806e16d8aaa981e8757d3868fe67a489`, fetched as a checksum-pinned source archive on a digest-pinned Debian base. The licence is **BSD 3-Clause** (upstream `LICENSING`, copyright 2009-2011 Aaron Conole); the image copies that notice to `/usr/local/share/sfuzz/LICENSING`. The victim never executes input, and the internal Docker network gives the fuzzer no external egress.

## SFuzz modes and trace coverage

| Mode | Public source | Meaning | Trace coverage |
|---|---|---|---|
| `-T` | upstream README/help | TCP network transport | `attack-tcp.pcap` |
| `-U` | upstream README/help | UDP network transport | `attack-udp.pcap` |
| `-O` | upstream README/help | write generated cases locally | not traced: no network traffic |
| `-u` | upstream help | Unix stream name | not traced: local-only and not hooked up by this revision's fuzz loop |
| `-d` | upstream help | Unix datagram name | not traced: local-only and not hooked up by this revision's fuzz loop |

## attack-tcp.pcap

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (HTTP responder)
  loop SFuzz TCP cases
    A->>V: HTTP/CGI request containing one fuzz marker
    V-->>A: fixed 200 response
  end
```

The TCP trace covers SFuzz `-T`. It contains malformed CGI/request-line cases using upstream-style markers such as `AREALLYBADSTRING`, printf-format text, a traversal string and one repeated-character sequence. These are detection markers, not a working exploit; the victim only reads the request and returns a fixed response. A fuzzing detector should fire on this trace.

## attack-udp.pcap

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (UDP listener)
  loop three 4000-byte SFuzz datagrams
    A->>V: first IPv4 fragment with UDP port 51002
    A->>V: trailing IPv4 fragments
    V-->>A: short acknowledgement after reassembly
  end
```

The UDP trace covers SFuzz `-U`. Each datagram is larger than the Ethernet MTU, so the sending kernel fragments it before it reaches the victim. This is the mode that the Kitsune benchmark's HTTP-only rules missed. A transport-aware detector should fire on the UDP/51002 traffic and can use the fragment chain as corroborating evidence.

## benign.pcap

```mermaid
sequenceDiagram
  participant C as Client (generator)
  participant V as Server (web and UDP responder)
  C->>V: ordinary HTTP GET on TCP 80
  V-->>C: fixed 200 response
  C->>V: one small UDP probe to port 51002
  V-->>C: short acknowledgement
```

The benign trace uses the same services without fuzz markers. Its UDP datagram fits in one IPv4 packet, so a fragment-based rule must stay silent; ordinary HTTP must not be treated as malformed merely because it uses the same victim.

## References
- [apconole/Simple-Fuzzer](https://github.com/apconole/Simple-Fuzzer) — upstream source, README and command-line modes; the historical `orgcandman/Simple-Fuzzer` path redirects to this renamed `apconole` upstream
- [Upstream `LICENSING` at the pinned commit](https://github.com/apconole/Simple-Fuzzer/blob/9c01dab0806e16d8aaa981e8757d3868fe67a489/LICENSING) — BSD 3-Clause licence and copyright notice
- [Kali sfuzz tool page](https://kali.org/tools/sfuzz) — public packaging description of Simple Fuzzer as a black-box testing utility
- [Mirsky et al., Kitsune: An Ensemble of Autoencoders for Online Network Intrusion Detection](https://arxiv.org/pdf/1802.09089v1) — Table III names SFuzz for random commands to camera web-server CGIs
- [CAPEC-28: Fuzzing](https://capec.mitre.org/data/definitions/28.html) — fuzzing as an attack pattern used to identify weaknesses
- [MITRE ATT&CK T1595.002: Active Scanning, Vulnerability Scanning](https://attack.mitre.org/techniques/T1595/002/) — scanning targets for weaknesses that can be used during targeting
- [RFC 791: Internet Protocol](https://www.rfc-editor.org/rfc/rfc791.html) — IPv4 fragmentation and reassembly fields
