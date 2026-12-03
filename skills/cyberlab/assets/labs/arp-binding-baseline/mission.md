# Mission: baseline learning window followed by an IP-MAC binding deviation

- Scope: one victim UDP receiver, one benign peer and one attacker/generator on an internal TEST-NET Docker network; a direct victim-peer baseline is learned before the attacker changes the peer IP's observed MAC binding.
- Consumer: `montimage-projects/security-rule-generator` baseline-learning rules that learn the first seconds of a trace and then detect an IP-MAC binding change.
- Protocol: UDP over port 5000, broadcast and unicast ARP, and one harmless ICMP probe.
- Standards: RFC 826 An Ethernet Address Resolution Protocol (RFC 826); CAPEC-94 Adversary in the Middle (AiTM) (CAPEC); ATT&CK T1557.002 Adversary-in-the-Middle: ARP Cache Poisoning (ATT&CK).
- Method: real containers generate the traffic. The peer streams UDP to the victim for a learning window of at least 8 seconds; the attacker then either poisons both ARP caches and relays in userspace or leaves the stream direct in the benign twin.
- Traces: `attack.pcap` — an 8-second learning window with a direct victim-peer UDP baseline and no IP-MAC binding deviation, followed by forged ARP replies binding the peer IP to the attacker MAC and relayed stream frames.
- Traces: `benign.pcap` — the same hosts and 8-second learning window, with the direct victim-peer baseline maintained for the whole run and no binding deviation.
- Generator choice: a real lab is required because the rule learns timing and per-host behavior from real ARP, UDP and ICMP traffic.
- Out of scope: kernel forwarding, Internet targets, exploit payloads, writing detection rules, running a detector, scoring detection quality, and modifying the existing `arp-mitm` template.

`expect.json` must prove the learned baseline exists before 8 seconds, the deviation is absent before 8 seconds and present after it in the attack trace, and the benign twin keeps the baseline without the deviation.
