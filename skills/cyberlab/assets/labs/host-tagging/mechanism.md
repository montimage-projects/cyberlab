# Mechanism: host tagging after a detectable port scan

**Who is who:** the tagged host is the lab's `generator` service (a standard-library Python scanner and client); the victim is the `victim` service (nginx on TCP 80); the benign second client is the `client` service, which sends the same ordinary HTTP traffic but never scans. The three services hold fixed TEST-NET addresses in `docker-compose.yml`: victim `198.51.100.100`, generator `198.51.100.101` and client `198.51.100.102` inside the lab-only subnet `198.51.100.96/28`.

```mermaid
sequenceDiagram
  participant C as Background client (client)
  participant A as Tagged host (generator)
  participant V as Victim (nginx)
  C->>V: ordinary HTTP requests, before and during the act
  loop 40 closed high ports
    A->>V: TCP SYN
    V-->>A: RST, ACK
  end
  Note over A,V: the detectable act ends before follow-up starts
  A->>V: later ordinary traffic (or ARP-only traffic)
  C->>V: the same ordinary HTTP traffic, still untagged
```

A host-tagging detection rule has two parts. First, a detector recognizes an act — here a TCP connect scan of closed high ports, which leaves one source sending SYNs to many destination ports (CAPEC-301, ATT&CK T1046). The rule then tags that host and matches its later packets until an expiry. The second client is the control: it sends ordinary HTTP requests throughout but never performs the scan, so it must stay untagged.

The ordinary follow-up is HTTP `GET /` on TCP 80. The expiry variant uses a stated expiry of **6 seconds after the last scan SYN**: expectations count follow-up both inside that window and after it. The non-IP variant sends only broadcast ARP requests from the tagged host after the scan, so a consumer can exercise tagging by MAC address when no IP packet is present.

## attack.pcap
Roles: attacker = generator, victim = victim, background client = client

```mermaid
sequenceDiagram
  participant C as Background client (client)
  participant A as Tagged host (generator)
  participant V as Victim (nginx)
  C->>V: HTTP before the scan
  loop ports 8100 to 8139
    A->>V: SYN
    V-->>A: RST, ACK
  end
  loop 10 follow-up requests, about 1 s apart
    A->>V: HTTP GET /
    V-->>A: 200 OK
  end
  C->>V: HTTP throughout
```

The scanning host performs the detectable act first, then sends ordinary HTTP traffic for the stated follow-up period. The background client sends the same ordinary traffic before and after the act but never scans. A host-tagging rule should tag the generator's follow-up and leave the client's traffic untagged.

## attack-arp.pcap
Roles: attacker = generator, victim = victim, background client = client

```mermaid
sequenceDiagram
  participant C as Background client (client)
  participant A as Tagged host (generator)
  participant V as Victim (nginx)
  loop ports 8100 to 8139
    A->>V: SYN
    V-->>A: RST, ACK
  end
  loop 8 ARP requests, about 1 s apart
    A->>V: broadcast ARP who-has victim
  end
  C->>V: HTTP throughout
```

After the scan, the tagged host sends no IP packet: its follow-up is ARP only. Because the scan's Ethernet source and the later ARP sender hardware address are the same lab host MAC, this variant exercises host tagging by MAC rather than by IP. The background client's ordinary HTTP traffic remains present as the benign control.

## attack-expiry.pcap
Roles: attacker = generator, victim = victim, background client = client

```mermaid
sequenceDiagram
  participant C as Background client (client)
  participant A as Tagged host (generator)
  participant V as Victim (nginx)
  loop ports 8100 to 8139
    A->>V: SYN
    V-->>A: RST, ACK
  end
  Note over A,V: stated expiry is 6 s after the last scan SYN
  A->>V: HTTP inside the 6 s expiry
  A->>V: HTTP after the 6 s expiry
  C->>V: HTTP throughout
```

The scanning host sends 14 ordinary follow-up requests over about 13 seconds. Several fall inside the stated 6-second expiry and several fall after it, so a consumer can check that host tagging stops at expiry. The exact request times are real lab timing, not crafted timestamps.

## benign.pcap
Roles: client = generator, server = victim, background client = client

```mermaid
sequenceDiagram
  participant C as Background client (client)
  participant G as Ordinary client (generator)
  participant V as Victim (nginx)
  par ordinary traffic
    G->>V: HTTP GET /
  and same ordinary traffic
    C->>V: HTTP GET /
  end
  V-->>G: 200 OK
  V-->>C: 200 OK
```

Both hosts send the same ordinary HTTP traffic and neither scans the closed high-port range. A host-tagging rule has no detecting act here, so neither host's later traffic should be tagged.

## References

- [Nmap: TCP Connect Scan (-sT)](https://nmap.org/book/scan-methods-connect-scan.html) — how a connect scan works and what it leaves on the wire.
- [MITRE ATT&CK T1046: Network Service Discovery](https://attack.mitre.org/techniques/T1046/) — the technique the detectable act represents.
- [CAPEC-301: TCP Connect Scan](https://capec.mitre.org/data/definitions/301.html) — the attack-pattern description this lab follows.
- [RFC 9293: Transmission Control Protocol](https://www.rfc-editor.org/rfc/rfc9293) — the SYN and RST behavior of the scan.
- [RFC 826: An Ethernet Address Resolution Protocol](https://www.rfc-editor.org/rfc/rfc826) — the ARP request format and broadcast follow-up.
