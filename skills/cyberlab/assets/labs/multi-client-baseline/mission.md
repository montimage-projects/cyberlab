# Mission: baseline learning windows followed by per-host peer-port and rate deviations

- Scope: one victim web server, one deviating generator and two benign clients on an internal TEST-NET Docker network; all three clients first learn a cleartext HTTP baseline, then only the generator deviates.
- Consumer: `montimage-projects/security-rule-generator` baseline-learning rules that learn per-host behavior and then detect a new peer or port, or a rate above the learned baseline.
- Protocol: cleartext HTTP/1.1 over TCP ports 80 and 8080.
- Standards: none — behavior-shape evidence for baseline-learning rules, not a specific attack.
- Method: real containers generate the traffic. nginx serves both ports; two Python clients remain benign throughout; the generator keeps an 8-second port-80 learning window before adding port 8080 or increasing its request rate, with benign twin modes that never deviate.
- Traces: `new-port.pcap` — an 8-second learning window with port-80 HTTP traffic from the generator and both benign clients and no port-8080 traffic, followed by generator requests to the victim's new port 8080 while the baseline continues.
- Traces: `new-port-benign.pcap` — the same hosts and 8-second learning window, with port-80 baseline traffic maintained for the whole run and no port-8080 traffic.
- Traces: `rate-spike.pcap` — an 8-second learning window with baseline-rate HTTP traffic from the generator and both benign clients, followed by a generator rate spike above the learned rate while the benign clients continue.
- Traces: `rate-spike-benign.pcap` — the same hosts and 8-second learning window, with the generator and both benign clients maintaining the baseline rate for the whole run.
- Generator choice: a real lab is required because the rules learn timing, rates and per-host behavior from real client/server traffic.
- Out of scope: exploit payloads, Internet targets, writing detection rules, running a detector, scoring detection quality, and direct host-to-host traffic invisible to the victim-side capture.

`expect.json` must prove the learning-window baseline exists before 8 seconds, each deviation is absent before 8 seconds and present after it in its deviation trace, each benign twin maintains the baseline, and two benign clients besides the generator are present.
