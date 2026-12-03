# Mechanism: multi-source HTTP connection flood with per-source rate and jitter

The lab has three kinds of role: the `victim` is the nginx server under attack, `attacker-1` .. `attacker-10` are ten independent source containers, and `generator` is the gating coordinator. Each attacker opens short HTTP connections to the victim at a target per-source rate; the generator itself sends no traffic and only waits for every attacker to finish, so the run gates on a single service while the flood comes from ten distinct sources. The capture shares the victim's network namespace, so every source-to-victim connection and its reply are visible.

```mermaid
flowchart LR
  a1["attacker-1 .. attacker-10"]
  g["generator: gating coordinator, no traffic"]
  v["victim: nginx"]
  a1 -- "K SYN connections each, port 80" --> v
  v -- "HTTP 200" --> a1
  a1 -. "done/fail markers on shared volume" .-> g
```

Each attacker opens exactly K = ATTACK_RATE * ATTACK_SECONDS connections, one fresh SYN per connection, so the pcap shows K attacker-initiated SYNs per source. JITTER perturbs only the spacing between connections and never K, and each source seeds its jitter from its own name so the ten sources are not in lockstep. ATTACKERS caps how many of the ten sources actually send, so the source count is a runtime knob. The generator opens no TCP to the victim, so it never adds to the SYN count; it waits for every attacker's done-file on a shared volume and exits non-zero, naming the attacker, if any wrote a failure marker or did not finish in time. Real containers each get a distinct MAC from Docker, so the ten sources are distinct at layer 2 as well as by ip.src.

The CIC-IDS2018 floods used about 7.7 (HTTP) to 33 (TCP) connections per second per source across ten attackers. Those rates are design targets only: the lab defaults to 8 conn/s per source — at the HTTP-flood low end of the cited 7.7-33 band — to stay reproducible and well below the capture's drop threshold, and no threshold is ever tuned on the US26/CIC-IDS2018 evaluation captures. Any US26 re-run is reported as post-hoc.

## attack.pcap

Roles: attacker = attacker-1, attacker = attacker-2, attacker = attacker-3, attacker = attacker-4, attacker = attacker-5, attacker = attacker-6, attacker = attacker-7, attacker = attacker-8, attacker = attacker-9, attacker = attacker-10, victim = victim

```mermaid
flowchart LR
  a1["attacker-1 198.51.100.10"]
  a2["attacker-2 198.51.100.11"]
  more["attacker-3 .. attacker-10"]
  v["victim 198.51.100.2"]
  a1 -- "K SYN connections" --> v
  a2 -- "K SYN connections" --> v
  more -- "K SYN connections each" --> v
  v -- "HTTP 200" --> a1
```

Ten distinct sources (198.51.100.10 to 198.51.100.19) each open at least K connections to the victim on port 80, and nginx answers each with a small HTTP 200. The expectations require at least ten distinct ip.src values, at least K SYN connections per source, and no source outside the lab /27.

## benign.pcap

Roles: attacker = attacker-1, victim = victim

```mermaid
flowchart LR
  a1["attacker-1 198.51.100.10"]
  v["victim 198.51.100.2"]
  a1 -- "a few paced HTTP GETs" --> v
  v -- "HTTP 200" --> a1
```

A single source sends a few ordinary paced HTTP requests to the same victim. Its per-source connection count stays well below the flood threshold and no second source appears, so the pair tests both sides of a many-source, per-source-rate flood rule.

## References

- [CWE-400: Uncontrolled Resource Consumption](https://cwe.mitre.org/data/definitions/400.html) — the weakness a connection flood exploits: the victim consumes resources per connection without an effective bound.
- [CAPEC-125: Flooding](https://capec.mitre.org/data/definitions/125.html) — the attack pattern: a large number of interactions in a short time to exhaust the target.
- [MITRE ATT&CK T1499.002: Endpoint Denial of Service: Service Exhaustion Flood](https://attack.mitre.org/techniques/T1499/002/) — the technique (HTTP floods from many sources), a sub-technique of T1499, to which CAPEC-125 maps.
- [CSE-CIC-IDS2018 dataset](https://www.unb.ca/cic/datasets/ids-2018.html) — the source of the multi-attacker per-source rates used only as design targets; the evaluation captures are never opened or tuned against.
