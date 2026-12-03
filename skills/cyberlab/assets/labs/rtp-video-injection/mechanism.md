# Mechanism: RTP video injection through ARP cache poisoning

**Who is who:** the `victim` is an RTSP viewer at `192.0.2.10`; the `camera` is a pinned RTSP/RTP server at `192.0.2.20`; the `generator` is the attacker at `192.0.2.30`. The camera serves only a locally generated GStreamer `videotestsrc` test pattern over H.264/RTP. No camera footage, real video file or personal data enters the lab. The RTP payloader pins SSRC `0x1337c0de`, starts sequence numbers at 1000 and uses timestamp offset zero. Each container sets a fixed locally administered MAC at runtime: victim `02:00:00:00:00:10`, camera `02:00:00:00:00:20`, attacker `02:00:00:00:00:30`.

```mermaid
sequenceDiagram
  participant C as Camera RTSP/RTP stand-in
  participant A as Attacker generator
  participant V as Victim RTSP viewer
  V->>C: RTSP OPTIONS, DESCRIBE, SETUP and PLAY
  C->>V: direct H.264 RTP over UDP, fixed SSRC
  A->>V: harmless ICMP probe before the mode diverges
  A->>V: forged ARP reply mapping camera IP to attacker MAC
  A->>C: forged ARP reply mapping victim IP to attacker MAC
  loop poisoned exchange
    C->>A: RTP or RTCP frame whose IP destination is victim
    A->>V: userspace relay of the same IP packet
    V->>A: RTCP or RTSP frame whose IP destination is camera
    A->>C: userspace relay of the same IP packet
  end
  A->>V: injected RTP burst, camera IP but attacker MAC, same SSRC, far-future sequence and timestamp
```

The lab reuses the ARP cache-poisoning man-in-the-middle construction in its own userspace relay. The attacker overwrites both endpoints' ARP state with its own MAC for the other host's IP, reads the frames that arrive at that MAC and forwards them with Scapy. Kernel `ip_forward` is never enabled. Because poisoned frames still arrive on the attacker interface, Linux would otherwise answer some of them with ICMP Redirects; the attacker drops only that redirect side effect inside its own network namespace.

The video-injection step is deliberately small and deterministic. The relay learns the UDP ports and SSRC from a camera-to-victim RTP packet, copies that generated H.264 RTP payload, and emits eight packets with Ethernet source `02:00:00:00:00:30`, IP source `192.0.2.20`, the same SSRC, sequence numbers starting at 60000 and timestamps starting at `0x60000000`. The payload is copied from the generated test-pattern stream, so the trace contains no real or personal video. The important wire evidence is the combination of continuity and discontinuity: the injected packets claim to belong to the same RTP session by SSRC, but their sequence/timestamp values are far outside the legitimate progression and their Ethernet source is the attacker.

The capture shares the victim's network namespace. It therefore shows the victim's RTSP control connection, direct RTP before poisoning, spoofed ARP replies, relayed stream frames arriving from the attacker MAC while retaining the camera IP, and the injected RTP burst. The camera does not need to be malicious or modified during the attack; it keeps serving the same generated stream.

## attack.pcap

Roles: victim = 192.0.2.10, camera = 192.0.2.20, attacker = 192.0.2.30

```mermaid
sequenceDiagram
  participant C as Camera RTSP/RTP stand-in
  participant A as Attacker generator
  participant V as Victim RTSP viewer
  V->>C: RTSP negotiation and playback request
  C->>V: initial direct generated RTP stream
  A->>V: harmless ICMP probe
  loop every poison interval
    A->>V: forged reply camera IP is at attacker MAC
    A->>C: forged reply victim IP is at attacker MAC
  end
  loop relayed stream
    C->>A: RTP frame for victim IP
    A->>V: relayed with attacker Ethernet source
    V->>A: RTCP or RTSP frame for camera IP
    A->>C: relayed with attacker Ethernet source
  end
  A->>V: eight same-SSRC RTP packets with sequence discontinuity
```

The attacker sends the same small ICMP probe in both modes before the attack branch, so the host itself is visible by its own IP without being part of the media exchange. It then poisons the victim and camera entries, relays the continuing stream in userspace and injects the short same-SSRC RTP burst. The fixed legitimate SSRC is `0x1337c0de`; legitimate sequence numbers remain far below 60000 during the bounded run, while injected sequence numbers start at 60000. This is a sequence discontinuity and is accompanied by a deliberately unrelated timestamp base.

## benign.pcap

Roles: victim = 192.0.2.10, camera = 192.0.2.20, attacker = 192.0.2.30

```mermaid
sequenceDiagram
  participant C as Camera RTSP/RTP stand-in
  participant A as Idle generator
  participant V as Victim RTSP viewer
  A->>V: same harmless ICMP probe
  V->>C: RTSP negotiation and playback request
  loop stream interval
    C->>V: generated H.264 RTP over UDP
    V-->>C: RTSP or RTCP control traffic
  end
  Note over A: no poisoning, no relay and no injection
```

The same hosts run the same generated camera stream for the same bounded window. The generator only truthfully announces its own IP-to-MAC binding and sends the same small ICMP probe as in attack mode, then waits and exits. There are no forged ARP replies, no camera-IP frames behind the attacker MAC and no same-SSRC packets at the injector's far-future sequence numbers. The RTP packets arrive at the normal 25 fps cadence without an interruption.

## References

- [MITRE ATT&CK T1557.002: Adversary-in-the-Middle: ARP Cache Poisoning](https://attack.mitre.org/techniques/T1557/002/) — the positioning technique used before injection, checked at its source.
- [CAPEC-94: Adversary in the Middle (AiTM)](https://capec.mitre.org/data/definitions/94.html) — the attack pattern this lab follows, checked at its source.
- [RFC 826: An Ethernet Address Resolution Protocol](https://www.rfc-editor.org/rfc/rfc826) — ARP request and reply fields.
- [RFC 3550: RTP: A Transport Protocol for Real-Time Applications](https://www.rfc-editor.org/rfc/rfc3550) — RTP sequence number, timestamp and SSRC semantics.
