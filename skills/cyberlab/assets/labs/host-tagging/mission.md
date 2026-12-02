# Mission: host tagging after a detectable act

- Scope: one lab-only victim web server, one scanning host and one benign background client on an internal TEST-NET Docker network; no Internet or production traffic.
- Consumer: `montimage-projects/security-rule-generator` host-tagging rules, which tag a host after a detectable act and match later packets from the same IP or MAC until an expiry.
- Protocol: TCP connect scanning, cleartext HTTP/1.1 over TCP 80, and broadcast ARP.
- Standards: RFC 9293 (TCP SYN and RST behavior), RFC 826 (ARP), CAPEC-301 / ATT&CK T1046 (connect scanning as network service discovery).
- Method: real containers generate the traffic. nginx is the victim; a standard-library Python generator performs or omits the scan and sends follow-up traffic; a second Python client sends ordinary HTTP traffic throughout; tcpdump captures on the victim's interface.
- Traces: `attack.pcap` — a 40-port closed-port scan followed by ordinary HTTP from the scanner, while the second client sends the same HTTP traffic without scanning.
- Traces: `attack-arp.pcap` — the same scan followed only by ARP requests from the scanning host, exercising tagging by MAC address, while the second client continues HTTP.
- Traces: `attack-expiry.pcap` — the same scan followed by HTTP both inside and after a stated expiry of 6 seconds after the last scan SYN.
- Traces: `benign.pcap` — the same ordinary HTTP traffic from both hosts with no scan.
- Generator choice: the scan is a real connect scan of TCP ports 8100 through 8139. In `attack.pcap` the tagged host sends 10 follow-up HTTP requests, starting immediately after the scan and continuing about once per second for the stated follow-up period. The 6-second expiry is the lab's stated tag lifetime for consumers, not a property enforced by the network.
- Out of scope: exploit payloads, evasion, Internet targets, writing detection rules, running a detector, scoring detection quality, and spoofing another host's identity.

`expect.json` must prove the scan is present, follow-up occurs after it and shares the scanning host's IP or MAC, the second client never scans, benign traffic has no scan, and expiry traffic occurs on both sides of the 6-second boundary.
