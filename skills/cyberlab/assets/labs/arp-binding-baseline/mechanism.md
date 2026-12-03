# Mechanism: baseline window then an ARP IP-MAC binding deviation

**Who is who:** the `victim` is a UDP receiver at `192.0.2.10`; the `peer` is a benign streaming host at `192.0.2.20`; the `generator` is the attacker at `192.0.2.30`. Each container sets a fixed locally administered MAC at runtime: victim `02:00:00:00:00:10`, peer `02:00:00:00:00:20`, attacker `02:00:00:00:00:30`.

```mermaid
sequenceDiagram
  participant P as Peer benign streamer
  participant A as Attacker generator
  participant V as Victim receiver
  Note over P,V: learning window, at least 8 s
  P->>V: direct UDP stream and acknowledgements
  A->>V: harmless ICMP probe before the modes diverge
  Note over A: attack only
  A->>V: forged ARP reply mapping peer IP to attacker MAC
  A->>P: forged ARP reply mapping victim IP to attacker MAC
  loop poisoned exchange
    P->>A: UDP frame whose IP destination is victim
    A->>V: userspace relay of the same IP packet
    V->>A: acknowledgement whose IP destination is peer
    A->>P: userspace relay of the same IP packet
  end
```

The lab derives from `arp-mitm` but is a separate template so the original template can evolve independently. The peer first streams directly to the victim for the stated learning window. In attack mode the attacker then sends targeted ARP replies that bind the peer IP to the attacker MAC at the victim, and the victim IP to the attacker MAC at the peer. The IP source and destination stay those of the real hosts, but frames after poisoning are addressed at Ethernet layer to the attacker, which relays them in userspace. Although Docker starts the generator namespace with kernel forwarding available, attack mode installs forward-chain drops for victim/peer UDP; only the Scapy userspace relay can carry the poisoned stream.

The capture shares the victim's network namespace. Its BPF keeps ARP, ICMP and the UDP stream, but only frames sourced from the three documented fixed MACs. This keeps Docker's startup address-configuration frames, which can use temporary Docker-assigned MACs before the lab scripts set the fixed MACs, out of the learning window while retaining the victim-side ARP and relay evidence. Frames relayed onward from attacker to peer do not traverse the victim interface; the victim-side relay direction is enough to prove the changed binding.

## attack.pcap

Roles: victim = 192.0.2.10, peer = 192.0.2.20, attacker = 192.0.2.30

```mermaid
sequenceDiagram
  participant P as Peer benign streamer
  participant A as Attacker generator
  participant V as Victim receiver
  Note over P,V: first 8 s, direct baseline only
  P->>V: UDP frame
  V-->>P: acknowledgement
  A->>V: harmless ICMP probe
  loop every poison interval after the window
    A->>V: forged reply peer IP is at attacker MAC
    A->>P: forged reply victim IP is at attacker MAC
  end
  loop relayed stream
    P->>A: UDP frame for victim IP
    A->>V: relayed with attacker Ethernet source
    V->>A: acknowledgement for peer IP
    A->>P: relayed with attacker Ethernet source
  end
```

The attack trace is a baseline-then-deviation pair in one capture: the first 8 seconds contain the direct UDP exchange and no peer-IP binding to the attacker MAC; after that boundary the forged binding and relayed frames appear. The same ICMP probe as the benign mode marks the generator host without claiming another host's address.

## benign.pcap

Roles: victim = 192.0.2.10, peer = 192.0.2.20, attacker = 192.0.2.30

```mermaid
sequenceDiagram
  participant P as Peer benign streamer
  participant A as Idle generator
  participant V as Victim receiver
  Note over P,V: first 8 s, direct baseline only
  A->>V: same harmless ICMP probe
  loop stream interval for the whole run
    P->>V: UDP frame
    V-->>P: acknowledgement
  end
  Note over A: no poisoning and no relay
```

The benign twin uses the same hosts, timing and baseline stream. The generator truthfully announces only its own binding and sends the same harmless ICMP probe, then waits. No peer IP ever appears behind the attacker MAC, so a baseline-learning rule should keep the learned binding and stay silent.

## References

- [MITRE ATT&CK T1557.002: Adversary-in-the-Middle: ARP Cache Poisoning](https://attack.mitre.org/techniques/T1557/002/) — the technique this lab reproduces, checked at its source.
- [CAPEC-94: Adversary in the Middle (AiTM)](https://capec.mitre.org/data/definitions/94.html) — the attack pattern this lab follows, checked at its source.
- [RFC 826: An Ethernet Address Resolution Protocol](https://www.rfc-editor.org/rfc/rfc826) — ARP request and reply fields.
