# Saddam SSDP reflection mechanism

The lab has three roles: `generator` is the attacker, `reflector` is the vulnerable SSDP responder, and `victim` is the reflected-traffic target. The capture service shares the reflector's namespace so one trace sees both incoming M-SEARCH requests and outgoing amplified replies.

```mermaid
flowchart LR
  attacker["attacker/generator"]
  reflector["reflector/responder"]
  victim["victim/target"]
  attacker -- "spoofed M-SEARCH" --> reflector
  reflector -- "amplified response" --> victim
```

## attack.pcap

Roles: attacker = generator, reflector = reflector, victim = victim

```mermaid
flowchart LR
  attacker["generator: 198.51.100.52"]
  reflector["reflector: 198.51.100.51"]
  victim["victim: 198.51.100.50"]
  attacker -- "M-SEARCH src=victim, dst=reflector" --> reflector
  reflector -- "larger SSDP reply" --> victim
```

Saddam's pinned Python 2.7 code sends its documented SSDP payload over a raw IP socket after `pinject.IP` stamps the victim's lab address as the source. The reflector does not validate the source and replies from UDP/1900 to the apparent sender. The driver caps the run at one thread, 10 packets/s for 5 seconds.

## benign.pcap

Roles: victim = victim, reflector = reflector

```mermaid
flowchart LR
  victim["victim: 198.51.100.50"]
  reflector["reflector: 198.51.100.51"]
  victim -- "M-SEARCH to 239.255.255.250:1900" --> reflector
  reflector -- "SSDP reply" --> victim
```

The victim sends one ordinary multicast SSDP discovery. The responder's multicast membership lets it answer, while no generator traffic is sent.

## References

- [OffensivePython/Saddam](https://github.com/OffensivePython/Saddam) — pinned at commit `5e3a67b2d5af277b361278f70a6b07f7df3ccf09`; Apache-2.0 licence, recorded in the image labels and shipped in the archive.
- [OffensivePython/Pinject](https://github.com/OffensivePython/Pinject) — pinned at commit `a7e4f9120eafcebbe8701d52adf3627ee2c82a86`; MIT licence, recorded in the image labels and shipped in the archive.
- [MITRE ATT&CK T1498.002: Reflection Amplification](https://attack.mitre.org/techniques/T1498/002/) — the technique this lab reproduces.
