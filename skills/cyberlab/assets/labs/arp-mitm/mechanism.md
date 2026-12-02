# Mechanism: ARP cache-poisoning man-in-the-middle

**Who is who:** the `victim` is a UDP receiver at `203.0.113.10`; the `peer` is a camera stand-in at `203.0.113.20` that streams UDP frames to it; the `generator` is the attacker at `203.0.113.30`. The lab pins those TEST-NET addresses, and each container sets a fixed locally administered MAC at runtime: victim `02:00:00:00:00:10`, peer `02:00:00:00:00:20`, attacker `02:00:00:00:00:30`.

```mermaid
sequenceDiagram
  participant P as Peer camera stand-in
  participant A as Attacker generator
  participant V as Victim receiver
  P->>V: direct UDP stream and acknowledgements
  A->>V: harmless ICMP probe before the mode diverges
  A->>V: forged ARP reply mapping peer IP to attacker MAC
  A->>P: forged ARP reply mapping victim IP to attacker MAC
  loop poisoned exchange
    P->>A: UDP frame whose IP destination is victim
    A->>V: userspace relay of the same IP packet
    V->>A: acknowledgement whose IP destination is peer
    A->>P: userspace relay of the same IP packet
  end
```

ARP cache poisoning is an adversary-in-the-middle technique: the attacker answers the victim's and peer's ARP state with its own MAC for the other host's IP. Once both ends accept those bindings, their frames are addressed to the attacker at Ethernet layer while their IP destination remains the real endpoint. The attacker can therefore read and forward the exchange. In this lab forwarding is deliberately done in userspace with Scapy; kernel `ip_forward` is never enabled, so the isolation policy stays unchanged. Because the poisoned frames still arrive on the attacker interface, Linux would otherwise answer some of them with ICMP Redirects; the attacker container drops only that redirect side effect inside its own network namespace, so the trace shows the userspace relay rather than kernel forwarding or kernel repair advice.

The capture shares the victim's network namespace. It therefore shows the spoofed reply sent to the victim and every frame entering or leaving the victim: direct traffic before poisoning, the victim's frames toward the attacker MAC after poisoning, and relayed peer-to-victim frames arriving with the attacker's Ethernet source while keeping the peer's IP source. Frames relayed onward from attacker to peer do not traverse the victim interface, but both directions of the victim-peer application exchange are still visible at the victim.

## attack.pcap

Roles: victim = 203.0.113.10, peer = 203.0.113.20, attacker = 203.0.113.30

```mermaid
sequenceDiagram
  participant P as Peer camera stand-in
  participant A as Attacker generator
  participant V as Victim receiver
  P->>V: initial direct UDP stream and acknowledgements
  A->>V: harmless ICMP probe
  loop every poison interval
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

The peer first streams directly to the victim so both kernels hold correct ARP entries. The attacker sends the same small ICMP probe in both modes before the attack branch, so the host itself is visible by its own IP without being part of the proxied application exchange. The attacker then overwrites the victim and peer entries with repeated targeted ARP replies and relays the continuing stream in userspace. The important wire evidence is the mismatch: the peer's IP source appears behind the attacker's Ethernet source on frames reaching the victim.

## benign.pcap

Roles: victim = 203.0.113.10, peer = 203.0.113.20, attacker = 203.0.113.30

```mermaid
sequenceDiagram
  participant P as Peer camera stand-in
  participant A as Idle generator
  participant V as Victim receiver
  A->>V: same harmless ICMP probe
  loop stream interval
    P->>V: UDP frame
    V-->>P: acknowledgement
  end
  Note over A: no poisoning and no relay
```

The same hosts run the same UDP stream for the same length of time. The generator only truthfully announces its own IP-to-MAC binding and sends the same small ICMP probe as in the attack mode, then waits and exits: neither action is poisoning and neither claims the victim or peer address. There are no forged ARP replies and no frame with the peer's IP source behind the attacker's MAC.

## References

- [MITRE ATT&CK T1557.002: Adversary-in-the-Middle: ARP Cache Poisoning](https://attack.mitre.org/techniques/T1557/002/) — the technique this lab reproduces, checked at its source.
- [CAPEC-94: Adversary in the Middle (AiTM)](https://capec.mitre.org/data/definitions/94.html) — the attack pattern this lab follows, checked at its source.
- [RFC 826: An Ethernet Address Resolution Protocol](https://www.rfc-editor.org/rfc/rfc826) — ARP request and reply fields.
